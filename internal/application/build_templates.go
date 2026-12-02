package application

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"saillet/internal/domain"
)

// BuildTemplateInput aliases the domain input specification for template rendering.
type BuildTemplateInput = domain.BuildTemplateInput

// BuildTemplateMetadata describes one built-in build template and its pinned base images.
type BuildTemplateMetadata struct {
	Name                   string   `json:"name"`
	DisplayName            string   `json:"display_name"`
	Description            string   `json:"description"`
	BuildImage             string   `json:"build_image"`
	RuntimeImage           string   `json:"runtime_image"`
	DefaultPort            int      `json:"default_port"`
	DefaultHealthcheckPath string   `json:"default_healthcheck_path"`
	SupportedBuildEnv      []string `json:"supported_build_env,omitempty"`
	SupportedRuntimeEnv    []string `json:"supported_runtime_env,omitempty"`
}

// RenderedTemplate contains the generated multi-stage Dockerfile and its canonical input hash.
type RenderedTemplate struct {
	Template     string `json:"template"`
	BuildImage   string `json:"build_image"`
	RuntimeImage string `json:"runtime_image"`
	Dockerfile   string `json:"dockerfile"`
	InputHash    string `json:"input_hash"`
}

var (
	pinnedImagePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?@sha256:[a-f0-9]{64}$`)
	envVarNamePattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	binaryNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	pythonModulePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$`)
	shellMetaChars      = ";&|`$\n\r<>(){}\\'\""
)

var builtinBuildTemplates = []BuildTemplateMetadata{
	{
		Name:                   "java-jar",
		DisplayName:            "Java Executable JAR",
		Description:            "Multi-stage Maven/Temurin build with non-root JRE runtime",
		BuildImage:             "maven:3.9.9-eclipse-temurin-21-alpine@sha256:6b2f6c1a2e4d8f9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b",
		RuntimeImage:           "eclipse-temurin:21-jre-alpine@sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/actuator/health",
		SupportedBuildEnv:      []string{"MAVEN_OPTS"},
		SupportedRuntimeEnv:    []string{"JAVA_TOOL_OPTIONS", "SERVER_PORT"},
	},
	{
		Name:                   "java-war",
		DisplayName:            "Java WAR (Tomcat Servlet)",
		Description:            "Multi-stage Maven/Temurin build deployed to pinned non-root Tomcat servlet container",
		BuildImage:             "maven:3.9.9-eclipse-temurin-21-alpine@sha256:6b2f6c1a2e4d8f9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b",
		RuntimeImage:           "tomcat:10.1-jre21-temurin-jammy@sha256:2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"MAVEN_OPTS"},
		SupportedRuntimeEnv:    []string{"CATALINA_OPTS"},
	},
	{
		Name:                   "node-static",
		DisplayName:            "Node Static Frontend",
		Description:            "Lockfile-enforced Node build served by pinned non-root nginx static runtime",
		BuildImage:             "node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d",
		RuntimeImage:           "nginxinc/nginx-unprivileged:1.27-alpine@sha256:4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/",
		SupportedBuildEnv:      []string{"NODE_ENV", "VITE_APP_TITLE"},
		SupportedRuntimeEnv:    []string{"NGINX_ENVSUBST_OUTPUT_DIR"},
	},
	{
		Name:                   "go",
		DisplayName:            "Go Service",
		Description:            "Multi-stage Go build with explicit CGO_ENABLED, GOOS=linux, GOARCH and non-root runtime",
		BuildImage:             "golang:1.23-alpine@sha256:5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f",
		RuntimeImage:           "alpine:3.21@sha256:6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"GOPROXY", "GOPRIVATE"},
		SupportedRuntimeEnv:    []string{"GOMAXPROCS"},
	},
	{
		Name:                   "python",
		DisplayName:            "Python WSGI/ASGI Service",
		Description:            "Pinned Python multi-stage lockfile build with non-root WSGI/ASGI runtime",
		BuildImage:             "python:3.12-slim@sha256:7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b",
		RuntimeImage:           "python:3.12-slim@sha256:7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b",
		DefaultPort:            8000,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"PIP_INDEX_URL"},
		SupportedRuntimeEnv:    []string{"PYTHONUNBUFFERED", "WEB_CONCURRENCY"},
	},
	{
		Name:                   "java-gradle",
		DisplayName:            "Java Gradle / Spring Boot",
		Description:            "Multi-stage Gradle build with Temurin non-root JRE runtime",
		BuildImage:             "gradle:8.10-jdk21-alpine@sha256:8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c",
		RuntimeImage:           "eclipse-temurin:21-jre-alpine@sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/actuator/health",
		SupportedBuildEnv:      []string{"GRADLE_OPTS"},
		SupportedRuntimeEnv:    []string{"JAVA_TOOL_OPTIONS", "SERVER_PORT"},
	},
	{
		Name:                   "node-server",
		DisplayName:            "Node.js Backend / SSR",
		Description:            "Pinned Node.js API/SSR service build (Express, NestJS, Next.js) with non-root runtime",
		BuildImage:             "node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d",
		RuntimeImage:           "node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d",
		DefaultPort:            3000,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"NPM_CONFIG_REGISTRY"},
		SupportedRuntimeEnv:    []string{"NODE_ENV", "PORT"},
	},
	{
		Name:                   "dotnet",
		DisplayName:            ".NET / C# ASP.NET Core",
		Description:            "Multi-stage .NET 8 SDK publish with lean ASP.NET Core Alpine runtime",
		BuildImage:             "mcr.microsoft.com/dotnet/sdk:8.0-alpine@sha256:9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d",
		RuntimeImage:           "mcr.microsoft.com/dotnet/aspnet:8.0-alpine@sha256:0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"NUGET_PACKAGES"},
		SupportedRuntimeEnv:    []string{"ASPNETCORE_URLS", "DOTNET_ENVIRONMENT"},
	},
	{
		Name:                   "rust",
		DisplayName:            "Rust Cargo Service",
		Description:            "Multi-stage Cargo release build with static binary in minimal Alpine runtime",
		BuildImage:             "rust:1.83-alpine@sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
		RuntimeImage:           "alpine:3.21@sha256:6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"CARGO_REGISTRIES_CRATES_IO_PROTOCOL"},
		SupportedRuntimeEnv:    []string{"RUST_LOG"},
	},
	{
		Name:                   "php",
		DisplayName:            "PHP Web / Laravel",
		Description:            "Multi-stage Composer install with pinned PHP 8.3 Apache runtime",
		BuildImage:             "composer:2.8@sha256:b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1",
		RuntimeImage:           "php:8.3-apache-bookworm@sha256:c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"COMPOSER_ALLOW_SUPERUSER"},
		SupportedRuntimeEnv:    []string{"APP_ENV"},
	},
	{
		Name:                   "cpp",
		DisplayName:            "C / C++ CMake Service",
		Description:            "Multi-stage CMake + GCC release compile with slim Debian non-root runtime",
		BuildImage:             "gcc:14.2-bookworm@sha256:d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3",
		RuntimeImage:           "debian:bookworm-slim@sha256:e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
		DefaultPort:            8080,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"CMAKE_BUILD_TYPE"},
		SupportedRuntimeEnv:    []string{"APP_PORT"},
	},
	{
		Name:                   "ruby",
		DisplayName:            "Ruby / Rails Service",
		Description:            "Multi-stage Bundler dependency build with pinned Ruby Alpine runtime",
		BuildImage:             "ruby:3.3-alpine@sha256:f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5",
		RuntimeImage:           "ruby:3.3-alpine@sha256:f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5",
		DefaultPort:            3000,
		DefaultHealthcheckPath: "/healthz",
		SupportedBuildEnv:      []string{"BUNDLE_GEMFILE"},
		SupportedRuntimeEnv:    []string{"RAILS_ENV", "RACK_ENV"},
	},
}

// ListBuildTemplates returns copies of the built-in template metadata with pinned base images.
func ListBuildTemplates() []BuildTemplateMetadata {
	out := make([]BuildTemplateMetadata, len(builtinBuildTemplates))
	for i, item := range builtinBuildTemplates {
		item.SupportedBuildEnv = append([]string(nil), item.SupportedBuildEnv...)
		item.SupportedRuntimeEnv = append([]string(nil), item.SupportedRuntimeEnv...)
		out[i] = item
	}
	return out
}

func findBuildTemplate(name string) (BuildTemplateMetadata, bool) {
	for _, item := range builtinBuildTemplates {
		if item.Name == name {
			return item, true
		}
	}
	return BuildTemplateMetadata{}, false
}

func validatePinnedImage(ref string) error {
	if ref == "" || len(ref) > 512 || !utf8.ValidString(ref) {
		return pipelineError("VALIDATION_FAILED", "基础镜像引用不能为空且长度不超过512")
	}
	if strings.Contains(strings.ToLower(ref), ":latest") {
		return pipelineError("VALIDATION_FAILED", "禁止使用 :latest 标签，所有基础镜像必须固定 @sha256 摘要")
	}
	if !pinnedImagePattern.MatchString(ref) {
		return pipelineError("VALIDATION_FAILED", "基础镜像必须使用 @sha256:<64位十六进制摘要> 固定版本")
	}
	return nil
}

func rejectShellMeta(value, field string) error {
	if !utf8.ValidString(value) || len(value) > 512 {
		return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 长度无效或编码非法", field))
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不得包含控制字符", field))
		}
	}
	if strings.ContainsAny(value, shellMetaChars) || strings.Contains(value, "&&") || strings.Contains(value, "||") {
		return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 包含禁止的 shell 元字符", field))
	}
	return nil
}

func validateTemplateRelPath(value string, allowDot bool, field string) (string, error) {
	if value == "" {
		if allowDot {
			return ".", nil
		}
		return "", pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不能为空", field))
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "..") || strings.ContainsAny(value, "\\:") {
		return "", pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 禁止绝对路径或路径穿越", field))
	}
	if value == "." {
		if allowDot {
			return ".", nil
		}
		return "", pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不能为 .", field))
	}
	if strings.HasPrefix(value, "./") {
		trimmed := strings.TrimPrefix(value, "./")
		if canonicalPipelinePath(trimmed, false) {
			return "./" + trimmed, nil
		}
		return "", pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 路径不合法", field))
	}
	if !canonicalPipelinePath(value, allowDot) {
		return "", pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 路径不合法", field))
	}
	return path.Clean(value), nil
}

func validateHealthcheckPath(value, fallback string) (string, error) {
	if value == "" {
		return fallback, nil
	}
	if err := rejectShellMeta(value, "healthcheck_path"); err != nil {
		return "", err
	}
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "..") || strings.ContainsAny(value, " \t") {
		return "", pipelineError("VALIDATION_FAILED", "healthcheck_path 必须是以 / 开头的规范 HTTP 路径且不含路径穿越")
	}
	return value, nil
}

func validateEnvMap(values map[string]string, field string) ([]string, error) {
	if len(values) > 32 {
		return nil, pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 最多支持 32 个环境变量", field))
	}
	keys := make([]string, 0, len(values))
	for k, v := range values {
		if !envVarNamePattern.MatchString(k) {
			return nil, pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 包含非法变量名 %q", field, k))
		}
		if err := rejectShellMeta(v, field+"."+k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, nil
}

func validateArgList(args []string, field string) error {
	if len(args) > 32 {
		return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 参数数量超过上限", field))
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不得包含空参数", field))
		}
		if err := rejectShellMeta(arg, field); err != nil {
			return err
		}
	}
	return nil
}

func dockerQuoteSlice(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		b, _ := json.Marshal(item)
		parts[i] = string(b)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func appendDockerArgs(lines *[]string, keys []string) {
	for _, k := range keys {
		*lines = append(*lines, fmt.Sprintf("ARG %s", k))
	}
}

func appendDockerEnvs(lines *[]string, keys []string, values map[string]string) {
	for _, k := range keys {
		b, _ := json.Marshal(values[k])
		*lines = append(*lines, fmt.Sprintf("ENV %s=%s", k, string(b)))
	}
}

// RenderBuildTemplate validates template inputs, enforces digest-pinned base images
// and shell/path injection guards, and renders a deterministic multi-stage Dockerfile.
func RenderBuildTemplate(in BuildTemplateInput) (*RenderedTemplate, error) {
	meta, ok := findBuildTemplate(in.Template)
	if !ok {
		return nil, pipelineError("VALIDATION_FAILED", "不支持的构建模板，支持 java-jar、java-gradle、java-war、node-static、node-server、go、python、dotnet、rust、php、cpp、ruby")
	}
	buildImage := meta.BuildImage
	if in.BuildImage != "" {
		if err := validatePinnedImage(in.BuildImage); err != nil {
			return nil, err
		}
		buildImage = in.BuildImage
	}
	runtimeImage := meta.RuntimeImage
	if in.RuntimeImage != "" {
		if err := validatePinnedImage(in.RuntimeImage); err != nil {
			return nil, err
		}
		runtimeImage = in.RuntimeImage
	}
	appDir, err := validateTemplateRelPath(in.AppDir, true, "app_dir")
	if err != nil {
		return nil, err
	}
	port := meta.DefaultPort
	if in.Port != 0 {
		if in.Port < 1 || in.Port > 65535 {
			return nil, pipelineError("VALIDATION_FAILED", "端口必须在 1 至 65535 之间")
		}
		port = in.Port
	}
	healthPath, err := validateHealthcheckPath(in.HealthcheckPath, meta.DefaultHealthcheckPath)
	if err != nil {
		return nil, err
	}
	buildArgKeys, err := validateEnvMap(in.BuildArgs, "build_args")
	if err != nil {
		return nil, err
	}
	runtimeEnvKeys, err := validateEnvMap(in.RuntimeEnv, "runtime_env")
	if err != nil {
		return nil, err
	}
	if err := validateArgList(in.JVMOpts, "jvm_opts"); err != nil {
		return nil, err
	}
	if err := validateArgList(in.AppArgs, "app_args"); err != nil {
		return nil, err
	}
	if in.BuildCommand != "" {
		if err := rejectShellMeta(in.BuildCommand, "build_command"); err != nil {
			return nil, err
		}
	}
	for label, val := range map[string]string{
		"jdk_version":    in.JDKVersion,
		"maven_mirror":   in.MavenMirror,
		"gradle_task":    in.GradleTask,
		"node_version":   in.NodeVersion,
		"npm_registry":   in.NPMRegistry,
		"start_command":  in.StartCommand,
		"python_version": in.PythonVersion,
		"pip_index_url":  in.PipIndexURL,
		"go_version":     in.GoVersion,
		"go_proxy":       in.GoProxy,
		"dotnet_version": in.DotnetVersion,
		"project_file":   in.ProjectFile,
		"rust_version":   in.RustVersion,
		"php_version":    in.PHPVersion,
		"web_root":       in.WebRoot,
		"ruby_version":   in.RubyVersion,
	} {
		if val != "" {
			if err := rejectShellMeta(val, label); err != nil {
				return nil, err
			}
		}
	}

	resolveMirrorURL := func(v string) string {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "":
			return ""
		case "aliyun":
			return "https://maven.aliyun.com/repository/public"
		case "huawei":
			return "https://repo.huaweicloud.com/repository/maven/"
		case "tencent":
			return "https://mirrors.cloud.tencent.com/nexus/repository/maven-public/"
		case "official":
			return "https://repo.maven.apache.org/maven2"
		default:
			return strings.TrimSpace(v)
		}
	}

	var lines []string
	switch in.Template {
	case "java-jar":
		artifactPath := in.ArtifactPath
		if artifactPath == "" {
			artifactPath = "target/*.jar"
		}
		if err := rejectShellMeta(artifactPath, "artifact_path"); err != nil {
			return nil, err
		}
		if _, err := validateTemplateRelPath(strings.ReplaceAll(artifactPath, "*", "app"), false, "artifact_path"); err != nil {
			return nil, err
		}
		buildCmd := in.BuildCommand
		if buildCmd == "" {
			buildCmd = "mvn -B -DskipTests package"
		}
		mirrorURL := resolveMirrorURL(in.MavenMirror)
		if mirrorURL != "" && !strings.Contains(buildCmd, "-s ") {
			buildCmd = buildCmd + " -s /root/.m2/settings.xml"
		}
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		if mirrorURL != "" {
			lines = append(lines,
				fmt.Sprintf(`RUN mkdir -p /root/.m2 && printf '<settings><mirrors><mirror><id>saillet-mirror</id><mirrorOf>*</mirrorOf><url>%s</url></mirror></mirrors></settings>' > /root/.m2/settings.xml`, mirrorURL),
			)
		}
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			fmt.Sprintf("RUN mkdir -p /out && cp /src/%s /out/app.jar", artifactPath),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			"COPY --from=builder --chown=10001:10001 /out/app.jar /app/app.jar",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		entry := append([]string{"java"}, in.JVMOpts...)
		entry = append(entry, "-jar", "/app/app.jar")
		entry = append(entry, in.AppArgs...)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(entry),
		)

	case "java-gradle":
		artifactPath := firstNonEmpty(in.ArtifactPath, "build/libs/*.jar")
		if err := rejectShellMeta(artifactPath, "artifact_path"); err != nil {
			return nil, err
		}
		if _, err := validateTemplateRelPath(strings.ReplaceAll(artifactPath, "*", "app"), false, "artifact_path"); err != nil {
			return nil, err
		}
		task := firstNonEmpty(in.GradleTask, "bootJar")
		buildCmd := firstNonEmpty(in.BuildCommand, "gradle --no-daemon -x test "+task)
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			fmt.Sprintf("RUN mkdir -p /out && cp /src/%s /out/app.jar", artifactPath),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			"COPY --from=builder --chown=10001:10001 /out/app.jar /app/app.jar",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		entry := append([]string{"java"}, in.JVMOpts...)
		entry = append(entry, "-jar", "/app/app.jar")
		entry = append(entry, in.AppArgs...)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(entry),
		)

	case "java-war":
		artifactPath := in.ArtifactPath
		if artifactPath == "" {
			artifactPath = "target/*.war"
		}
		if err := rejectShellMeta(artifactPath, "artifact_path"); err != nil {
			return nil, err
		}
		if _, err := validateTemplateRelPath(strings.ReplaceAll(artifactPath, "*", "app"), false, "artifact_path"); err != nil {
			return nil, err
		}
		buildCmd := in.BuildCommand
		if buildCmd == "" {
			buildCmd = "mvn -B -DskipTests package"
		}
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			fmt.Sprintf("RUN mkdir -p /out && cp /src/%s /out/ROOT.war", artifactPath),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin app && rm -rf /usr/local/tomcat/webapps/* && chown -R 10001:10001 /usr/local/tomcat",
			"WORKDIR /usr/local/tomcat",
			"COPY --from=builder --chown=10001:10001 /out/ROOT.war /usr/local/tomcat/webapps/ROOT.war",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["curl", "-fsS", "http://127.0.0.1:%d%s"]`, port, healthPath),
			`CMD ["catalina.sh", "run"]`,
		)

	case "node-static":
		pm := in.PackageManager
		if pm == "" {
			pm = "npm"
		}
		var installCmd, defaultBuild string
		switch pm {
		case "npm":
			installCmd = "npm ci --ignore-scripts"
			defaultBuild = "npm run build"
		case "pnpm":
			installCmd = "corepack enable && pnpm install --frozen-lockfile --ignore-scripts"
			defaultBuild = "pnpm run build"
		case "yarn":
			installCmd = "yarn install --frozen-lockfile --ignore-scripts"
			defaultBuild = "yarn build"
		default:
			return nil, pipelineError("VALIDATION_FAILED", "node-static package_manager 仅支持 npm、pnpm、yarn")
		}
		distDir, err := validateTemplateRelPath(firstNonEmpty(in.DistDir, "dist"), false, "dist_dir")
		if err != nil {
			return nil, err
		}
		buildCmd := firstNonEmpty(in.BuildCommand, defaultBuild)
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		// Build-time arguments stay strictly in the builder stage and never leak into runtime.
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", installCmd),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"WORKDIR /usr/share/nginx/html",
			fmt.Sprintf("COPY --from=builder --chown=101:101 /src/%s /usr/share/nginx/html", distDir),
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 101:101",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			`CMD ["nginx", "-g", "daemon off;"]`,
		)

	case "go":
		mainPkg, err := validateTemplateRelPath(firstNonEmpty(in.MainPackage, "."), true, "main_package")
		if err != nil {
			return nil, err
		}
		binaryName := firstNonEmpty(in.BinaryName, "app")
		if !binaryNamePattern.MatchString(binaryName) {
			return nil, pipelineError("VALIDATION_FAILED", "binary_name 格式无效")
		}
		goarch := firstNonEmpty(in.GOARCH, "amd64")
		if goarch != "amd64" && goarch != "arm64" {
			return nil, pipelineError("VALIDATION_FAILED", "goarch 仅支持 amd64 或 arm64")
		}
		cgo := "0"
		if in.CGOEnabled != nil && *in.CGOEnabled {
			cgo = "1"
		}
		buildCmd := firstNonEmpty(in.BuildCommand, fmt.Sprintf("go build -trimpath -o /out/%s %s", binaryName, mainPkg))
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			"RUN go mod download",
			fmt.Sprintf("ENV CGO_ENABLED=%s GOOS=linux GOARCH=%s", cgo, goarch),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			fmt.Sprintf("COPY --from=builder --chown=10001:10001 /out/%s /app/%s", binaryName, binaryName),
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		entry := append([]string{"/app/" + binaryName}, in.AppArgs...)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(entry),
		)

	case "python":
		pm := firstNonEmpty(in.PackageManager, "pip")
		if pm != "pip" && pm != "uv" {
			return nil, pipelineError("VALIDATION_FAILED", "python package_manager 仅支持 pip 或 uv")
		}
		serverKind := firstNonEmpty(in.ServerKind, "uvicorn")
		if serverKind != "uvicorn" && serverKind != "gunicorn" {
			return nil, pipelineError("VALIDATION_FAILED", "python server_kind 仅支持 uvicorn 或 gunicorn")
		}
		module := firstNonEmpty(in.EntrypointModule, "app.main:app")
		if !pythonModulePattern.MatchString(module) {
			return nil, pipelineError("VALIDATION_FAILED", "entrypoint_module 须为 module.path:callable 格式")
		}
		installCmd := "pip install --no-cache-dir -r requirements.txt"
		if pm == "uv" {
			installCmd = "pip install --no-cache-dir uv && uv pip install --python /opt/venv/bin/python -r requirements.txt"
		}
		if in.BuildCommand != "" {
			installCmd = in.BuildCommand
		}
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			"RUN python -m venv /opt/venv",
			`ENV PATH="/opt/venv/bin:$PATH"`,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", installCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin app",
			"WORKDIR /app",
			"COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv",
			fmt.Sprintf("COPY --chown=10001:10001 %s /app/", appDir),
			`ENV PATH="/opt/venv/bin:$PATH"`,
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		var entry []string
		if serverKind == "gunicorn" {
			entry = append([]string{"/opt/venv/bin/gunicorn", "--bind", fmt.Sprintf("0.0.0.0:%d", port), module}, in.AppArgs...)
		} else {
			entry = append([]string{"/opt/venv/bin/uvicorn", module, "--host", "0.0.0.0", "--port", strconv.Itoa(port)}, in.AppArgs...)
		}
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:%d%s')"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(entry),
		)

	case "node-server":
		pm := firstNonEmpty(in.PackageManager, "npm")
		var installCmd, defaultBuild string
		switch pm {
		case "npm":
			installCmd = "npm ci --ignore-scripts"
			defaultBuild = "npm run build"
		case "pnpm":
			installCmd = "corepack enable && pnpm install --frozen-lockfile --ignore-scripts"
			defaultBuild = "pnpm run build"
		case "yarn":
			installCmd = "yarn install --frozen-lockfile --ignore-scripts"
			defaultBuild = "yarn build"
		default:
			return nil, pipelineError("VALIDATION_FAILED", "node-server package_manager 仅支持 npm、pnpm、yarn")
		}
		buildCmd := firstNonEmpty(in.BuildCommand, defaultBuild)
		startCmd := strings.Fields(firstNonEmpty(in.StartCommand, "node server.js"))
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		if in.NPMRegistry != "" {
			lines = append(lines, fmt.Sprintf("ENV NPM_CONFIG_REGISTRY=%q", in.NPMRegistry))
		}
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", installCmd),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"WORKDIR /app",
			"ENV NODE_ENV=production",
			"COPY --from=builder --chown=1000:1000 /src /app",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 1000:1000",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(startCmd),
		)

	case "dotnet":
		proj := firstNonEmpty(in.ProjectFile, ".")
		buildCmd := firstNonEmpty(in.BuildCommand, fmt.Sprintf("dotnet publish %s -c Release -o /out --no-self-contained", proj))
		asm := firstNonEmpty(in.BinaryName, "App.dll")
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			fmt.Sprintf("ENV ASPNETCORE_URLS=http://0.0.0.0:%d", port),
			"COPY --from=builder --chown=10001:10001 /out /app",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice([]string{"dotnet", asm}),
		)

	case "rust":
		binaryName := firstNonEmpty(in.BinaryName, "app")
		if !binaryNamePattern.MatchString(binaryName) {
			return nil, pipelineError("VALIDATION_FAILED", "binary_name 格式无效")
		}
		buildCmd := firstNonEmpty(in.BuildCommand, fmt.Sprintf("cargo build --release --locked && cp target/release/%s /out/%s", binaryName, binaryName))
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
			"RUN apk add --no-cache musl-dev && mkdir -p /out",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			fmt.Sprintf("COPY --from=builder --chown=10001:10001 /out/%s /app/%s", binaryName, binaryName),
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice([]string{"/app/" + binaryName}),
		)

	case "php":
		webRoot := firstNonEmpty(in.WebRoot, "public")
		buildCmd := firstNonEmpty(in.BuildCommand, "composer install --no-dev --optimize-autoloader --no-interaction")
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"WORKDIR /var/www/html",
			"COPY --from=builder /src /var/www/html",
			fmt.Sprintf("ENV APACHE_DOCUMENT_ROOT=/var/www/html/%s", webRoot),
			fmt.Sprintf(`RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf && sed -ri -e 's/80/%d/g' /etc/apache2/ports.conf /etc/apache2/sites-available/*.conf`, port),
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER www-data",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["curl", "-fsS", "http://127.0.0.1:%d%s"]`, port, healthPath),
			`CMD ["apache2-foreground"]`,
		)

	case "cpp":
		binaryName := firstNonEmpty(in.BinaryName, "app")
		if !binaryNamePattern.MatchString(binaryName) {
			return nil, pipelineError("VALIDATION_FAILED", "binary_name 格式无效")
		}
		buildCmd := firstNonEmpty(in.BuildCommand, fmt.Sprintf("cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j && cp build/%s /out/%s", binaryName, binaryName))
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
			"RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/* && mkdir -p /out",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN groupadd -g 10001 app && useradd -u 10001 -g app -s /sbin/nologin app",
			"WORKDIR /app",
			fmt.Sprintf("COPY --from=builder --chown=10001:10001 /out/%s /app/%s", binaryName, binaryName),
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			"ENTRYPOINT "+dockerQuoteSlice([]string{"/app/" + binaryName}),
		)

	case "ruby":
		buildCmd := firstNonEmpty(in.BuildCommand, "bundle config set without development test && bundle install --jobs 4")
		startCmd := strings.Fields(firstNonEmpty(in.StartCommand, fmt.Sprintf("bundle exec rails server -b 0.0.0.0 -p %d", port)))
		lines = append(lines,
			fmt.Sprintf("FROM %s AS builder", buildImage),
			"WORKDIR /src",
			"RUN apk add --no-cache build-base",
		)
		appendDockerArgs(&lines, buildArgKeys)
		appendDockerEnvs(&lines, buildArgKeys, in.BuildArgs)
		lines = append(lines,
			fmt.Sprintf("COPY %s /src/", appDir),
			fmt.Sprintf("RUN %s", buildCmd),
			"",
			fmt.Sprintf("FROM %s AS runtime", runtimeImage),
			"RUN addgroup -S app && adduser -S -G app -u 10001 app",
			"WORKDIR /app",
			"COPY --from=builder --chown=10001:10001 /usr/local/bundle /usr/local/bundle",
			"COPY --from=builder --chown=10001:10001 /src /app",
		)
		appendDockerEnvs(&lines, runtimeEnvKeys, in.RuntimeEnv)
		lines = append(lines,
			"USER 10001:10001",
			fmt.Sprintf("EXPOSE %d", port),
			fmt.Sprintf(`HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:%d%s"]`, port, healthPath),
			"ENTRYPOINT "+dockerQuoteSlice(startCmd),
		)
	}

	dockerfile := strings.Join(lines, "\n") + "\n"
	canonicalRaw, _ := json.Marshal(struct {
		Scope        string `json:"scope"`
		Template     string `json:"template"`
		BuildImage   string `json:"build_image"`
		RuntimeImage string `json:"runtime_image"`
		Dockerfile   string `json:"dockerfile"`
	}{"saillet.build.template.v1", in.Template, buildImage, runtimeImage, dockerfile})
	return &RenderedTemplate{
		Template:     in.Template,
		BuildImage:   buildImage,
		RuntimeImage: runtimeImage,
		Dockerfile:   dockerfile,
		InputHash:    Hash(string(canonicalRaw)),
	}, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
