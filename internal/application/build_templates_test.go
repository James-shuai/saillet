package application

import (
	"strings"
	"testing"
)

func TestListBuildTemplatesPinnedDigests(t *testing.T) {
	items := ListBuildTemplates()
	if len(items) != 12 {
		t.Fatalf("expected 12 templates, got %d", len(items))
	}
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.Name] = true
		if strings.Contains(strings.ToLower(item.BuildImage), ":latest") || !strings.Contains(item.BuildImage, "@sha256:") {
			t.Fatalf("build image not pinned by sha256: %+v", item)
		}
		if strings.Contains(strings.ToLower(item.RuntimeImage), ":latest") || !strings.Contains(item.RuntimeImage, "@sha256:") {
			t.Fatalf("runtime image not pinned by sha256: %+v", item)
		}
	}
	for _, name := range []string{
		"java-jar", "java-gradle", "java-war",
		"node-static", "node-server",
		"go", "python", "dotnet", "rust", "php", "cpp", "ruby",
	} {
		if !seen[name] {
			t.Fatalf("missing template %s", name)
		}
	}
}

func TestRenderAllFiveBuildTemplates(t *testing.T) {
	cgo := false
	cases := []struct {
		name     string
		input    BuildTemplateInput
		mustHave []string
		mustNot  []string
	}{
		{
			name:  "java-jar",
			input: BuildTemplateInput{Template: "java-jar", Port: 9090, JVMOpts: []string{"-Xms256m", "-Xmx512m"}},
			mustHave: []string{
				"AS builder", "AS runtime", "USER 10001:10001", "WORKDIR /app", "EXPOSE 9090", "HEALTHCHECK",
				`ENTRYPOINT ["java", "-Xms256m", "-Xmx512m", "-jar", "/app/app.jar"]`,
			},
			mustNot: []string{":latest", "catalina.sh"},
		},
		{
			name:  "java-war",
			input: BuildTemplateInput{Template: "java-war"},
			mustHave: []string{
				"AS builder", "AS runtime", "USER 10001:10001", "/usr/local/tomcat/webapps/ROOT.war",
				`CMD ["catalina.sh", "run"]`, "EXPOSE 8080", "HEALTHCHECK",
			},
			mustNot: []string{":latest", `"-jar"`},
		},
		{
			name: "node-static",
			input: BuildTemplateInput{
				Template:       "node-static",
				PackageManager: "pnpm",
				DistDir:        "build",
				BuildArgs:      map[string]string{"VITE_API_SECRET": "build-only"},
				RuntimeEnv:     map[string]string{"PUBLIC_MODE": "prod"},
			},
			mustHave: []string{
				"pnpm install --frozen-lockfile", "nginxinc/nginx-unprivileged", "USER 101:101",
				"/usr/share/nginx/html", "EXPOSE 8080", "HEALTHCHECK",
			},
			mustNot: []string{":latest"},
		},
		{
			name: "go",
			input: BuildTemplateInput{
				Template:    "go",
				MainPackage: "./cmd/server",
				BinaryName:  "saillet-api",
				CGOEnabled:  &cgo,
				GOARCH:      "arm64",
			},
			mustHave: []string{
				"CGO_ENABLED=0 GOOS=linux GOARCH=arm64", "USER 10001:10001",
				`ENTRYPOINT ["/app/saillet-api"]`, "EXPOSE 8080", "HEALTHCHECK",
			},
			mustNot: []string{":latest"},
		},
		{
			name: "python",
			input: BuildTemplateInput{
				Template:         "python",
				PackageManager:   "uv",
				ServerKind:       "gunicorn",
				EntrypointModule: "svc.wsgi:app",
			},
			mustHave: []string{
				"uv pip install", "USER 10001:10001", "/opt/venv/bin/gunicorn",
				"svc.wsgi:app", "EXPOSE 8000", "HEALTHCHECK",
			},
			mustNot: []string{":latest"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, err := RenderBuildTemplate(tc.input)
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			second, err := RenderBuildTemplate(tc.input)
			if err != nil {
				t.Fatalf("second render failed: %v", err)
			}
			if first.Dockerfile != second.Dockerfile || first.InputHash != second.InputHash {
				t.Fatalf("non-deterministic render: %+v vs %+v", first, second)
			}
			for _, want := range tc.mustHave {
				if !strings.Contains(first.Dockerfile, want) {
					t.Fatalf("dockerfile missing %q:\n%s", want, first.Dockerfile)
				}
			}
			for _, forbid := range tc.mustNot {
				if strings.Contains(first.Dockerfile, forbid) {
					t.Fatalf("dockerfile contains forbidden %q:\n%s", forbid, first.Dockerfile)
				}
			}
			if tc.name == "node-static" {
				runtimeStage := strings.Split(first.Dockerfile, "AS runtime")[1]
				if strings.Contains(runtimeStage, "VITE_API_SECRET") {
					t.Fatalf("build-time var leaked into runtime stage:\n%s", runtimeStage)
				}
				if !strings.Contains(runtimeStage, "PUBLIC_MODE") {
					t.Fatalf("runtime env missing from runtime stage:\n%s", runtimeStage)
				}
			}
		})
	}
}

func TestRenderBuildTemplateRejectsLatestShellInjectionAndPathTraversal(t *testing.T) {
	badInputs := []struct {
		label string
		input BuildTemplateInput
	}{
		{"unknown template", BuildTemplateInput{Template: "elixir"}},
		{"latest build image", BuildTemplateInput{Template: "go", BuildImage: "golang:latest"}},
		{"latest with digest", BuildTemplateInput{Template: "go", BuildImage: "golang:latest@sha256:" + strings.Repeat("a", 64)}},
		{"unpinned runtime image", BuildTemplateInput{Template: "go", RuntimeImage: "alpine:3.21"}},
		{"shell semicolon in command", BuildTemplateInput{Template: "go", BuildCommand: "go build; rm -rf /"}},
		{"shell pipe in arg", BuildTemplateInput{Template: "java-jar", AppArgs: []string{"--port=8080 | cat /etc/passwd"}}},
		{"shell subshell in env", BuildTemplateInput{Template: "python", RuntimeEnv: map[string]string{"APP": "$(whoami)"}}},
		{"newline in build command", BuildTemplateInput{Template: "node-static", BuildCommand: "npm run build\nRUN evil"}},
		{"and-and in jvm opts", BuildTemplateInput{Template: "java-jar", JVMOpts: []string{"-Xmx1g && id"}}},
		{"path traversal app_dir", BuildTemplateInput{Template: "go", AppDir: "../secret"}},
		{"absolute app_dir", BuildTemplateInput{Template: "go", AppDir: "/etc"}},
		{"path traversal dist_dir", BuildTemplateInput{Template: "node-static", DistDir: "../../dist"}},
		{"bad goarch", BuildTemplateInput{Template: "go", GOARCH: "386"}},
		{"bad python module", BuildTemplateInput{Template: "python", EntrypointModule: "app;import os"}},
		{"bad healthcheck path", BuildTemplateInput{Template: "java-war", HealthcheckPath: "/healthz;id"}},
	}
	for _, tc := range badInputs {
		if _, err := RenderBuildTemplate(tc.input); err == nil {
			t.Errorf("expected error for %s, got nil", tc.label)
		}
	}
}

func TestRenderAllMainstreamTemplatesAndMavenMirror(t *testing.T) {
	javaMirror, err := RenderBuildTemplate(BuildTemplateInput{
		Template:    "java-jar",
		MavenMirror: "aliyun",
		Port:        8080,
	})
	if err != nil {
		t.Fatalf("java-jar maven mirror render failed: %v", err)
	}
	if !strings.Contains(javaMirror.Dockerfile, "maven.aliyun.com") || !strings.Contains(javaMirror.Dockerfile, "settings.xml") {
		t.Fatalf("expected maven mirror config in Dockerfile:\n%s", javaMirror.Dockerfile)
	}

	extraCases := []BuildTemplateInput{
		{Template: "java-gradle", GradleTask: "bootJar"},
		{Template: "node-server", StartCommand: "node dist/main.js"},
		{Template: "dotnet", ProjectFile: "src/Web.csproj", BinaryName: "Web.dll"},
		{Template: "rust", BinaryName: "api-rs"},
		{Template: "php", WebRoot: "public"},
		{Template: "cpp", BinaryName: "engine"},
		{Template: "ruby"},
	}
	for _, tc := range extraCases {
		res, err := RenderBuildTemplate(tc)
		if err != nil {
			t.Fatalf("template %s failed: %v", tc.Template, err)
		}
		if !strings.Contains(res.Dockerfile, "FROM ") || !strings.Contains(res.Dockerfile, "EXPOSE ") {
			t.Fatalf("template %s produced incomplete Dockerfile:\n%s", tc.Template, res.Dockerfile)
		}
	}
}
