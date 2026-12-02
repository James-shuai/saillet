package application

import (
	"testing"

	"saillet/internal/domain"
)

func boolPtr(b bool) *bool { return &b }

func TestK8sAdmissionValidation(t *testing.T) {
	baseLabels := map[string]string{
		LabelProjectID:     "proj-1",
		LabelTeamID:        "team-1",
		LabelApplicationID: "app-1",
		LabelEnvironmentID: "env-prod",
	}

	// Valid release Deployment
	validDep := domain.K8sAdmissionInput{
		ProjectID:      "proj-1",
		TeamID:         "team-1",
		ApplicationID:  "app-1",
		EnvironmentID:  "env-prod",
		Kind:           "Deployment",
		Labels:         baseLabels,
		TemplateLabels: baseLabels,
		PodSpec: &domain.K8sPodSpecInput{
			ServiceAccountName:           "team-1-sa",
			AutomountServiceAccountToken: boolPtr(false),
			Containers: []domain.K8sContainerInput{
				{Name: "web", Image: "registry.example.com/web:v1"},
			},
		},
	}
	if res := ValidateK8sAdmission(validDep); !res.Allowed {
		t.Fatalf("expected valid Deployment to pass, got violations: %v", res.Violations)
	}

	// CronJob requires labels on metadata, jobTemplate.metadata, and pod template.
	cronOK := domain.K8sAdmissionInput{
		ProjectID:         "proj-1",
		TeamID:            "team-1",
		ApplicationID:     "app-1",
		EnvironmentID:     "env-prod",
		Kind:              "CronJob",
		Labels:            baseLabels,
		JobTemplateLabels: baseLabels,
		TemplateLabels:    baseLabels,
		PodSpec: &domain.K8sPodSpecInput{
			AutomountServiceAccountToken: boolPtr(false),
			Containers:                   []domain.K8sContainerInput{{Name: "job", Image: "busybox"}},
		},
	}
	if res := ValidateK8sAdmission(cronOK); !res.Allowed {
		t.Fatalf("expected valid CronJob to pass, got %v", res.Violations)
	}
	cronMissingJobLabels := cronOK
	cronMissingJobLabels.JobTemplateLabels = map[string]string{LabelProjectID: "proj-1"}
	if res := ValidateK8sAdmission(cronMissingJobLabels); res.Allowed {
		t.Fatal("expected CronJob missing jobTemplate team label to be rejected")
	}

	// Ownership mutation rejected.
	mutated := validDep
	mutated.ExistingLabels = map[string]string{LabelProjectID: "proj-1", LabelTeamID: "team-other"}
	if res := ValidateK8sAdmission(mutated); res.Allowed {
		t.Fatal("expected ownership mutation to be rejected")
	}

	// Non-admin missing automountServiceAccountToken=false rejected.
	autoMountNil := validDep
	autoMountNil.PodSpec = &domain.K8sPodSpecInput{
		Containers: []domain.K8sContainerInput{{Name: "web"}},
	}
	if res := ValidateK8sAdmission(autoMountNil); res.Allowed {
		t.Fatal("expected missing automountServiceAccountToken=false to be rejected")
	}

	// Dangerous PodSpec settings rejected.
	dangerous := validDep
	dangerous.PodSpec = &domain.K8sPodSpecInput{
		AutomountServiceAccountToken: boolPtr(false),
		HostNetwork:                  true,
		HostPID:                      true,
		HostIPC:                      true,
		Volumes: []domain.K8sVolumeInput{
			{Name: "hp", Type: "hostPath", HostPath: "/var/log"},
		},
		Containers: []domain.K8sContainerInput{
			{
				Name:            "priv",
				Privileged:      true,
				CapabilitiesAdd: []string{"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE"},
				HostDevices:     []string{"/dev/sda"},
			},
		},
	}
	if res := ValidateK8sAdmission(dangerous); res.Allowed || len(res.Violations) < 7 {
		t.Fatalf("expected multiple security violations, got %+v", res)
	}

	// Non-admin RBAC / ServiceAccount rejected.
	for _, kind := range []string{"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "ServiceAccount"} {
		rbac := domain.K8sAdmissionInput{
			ProjectID: "proj-1", TeamID: "team-1", Kind: kind,
			Labels: map[string]string{LabelProjectID: "proj-1", LabelTeamID: "team-1"},
		}
		if res := ValidateK8sAdmission(rbac); res.Allowed {
			t.Fatalf("expected non-admin %s creation to be rejected", kind)
		}
	}

	// Cross-team references rejected unless explicitly approved.
	crossTeam := validDep
	crossTeam.PodSpec = &domain.K8sPodSpecInput{
		AutomountServiceAccountToken: boolPtr(false),
		ServiceAccountName:           "other-sa",
		ServiceAccountTeamID:         "team-2",
		Volumes: []domain.K8sVolumeInput{
			{Name: "cfg", Type: "configMap", TargetName: "shared-cfg", OwnerTeamID: "team-2"},
			{Name: "sec", Type: "secret", TargetName: "shared-sec", OwnerTeamID: "team-2"},
			{Name: "data", Type: "persistentVolumeClaim", TargetName: "shared-pvc", OwnerTeamID: "team-2"},
		},
		ImagePullSecrets: []domain.K8sNamedRef{{Name: "reg-pull", OwnerTeamID: "team-2"}},
		Containers: []domain.K8sContainerInput{
			{
				Name:    "app",
				EnvFrom: []domain.K8sEnvRefInput{{Kind: "secret", Name: "env-sec", OwnerTeamID: "team-2"}},
			},
		},
	}
	if res := ValidateK8sAdmission(crossTeam); res.Allowed || len(res.Violations) < 6 {
		t.Fatalf("expected cross-team violations, got %+v", res)
	}

	crossTeam.ApprovedCrossTeamRefs = []domain.CrossTeamResourceRef{
		{ResourceType: "serviceaccount", Name: "other-sa", OwnerTeamID: "team-2", Action: "use"},
		{ResourceType: "configmap", Name: "shared-cfg", OwnerTeamID: "team-2", Action: "use"},
		{ResourceType: "secret", Name: "shared-sec", OwnerTeamID: "team-2", Action: "use"},
		{ResourceType: "pvc", Name: "shared-pvc", OwnerTeamID: "team-2", Action: "use"},
		{ResourceType: "imagepullsecret", Name: "reg-pull", OwnerTeamID: "team-2", Action: "use"},
		{ResourceType: "secret", Name: "env-sec", OwnerTeamID: "team-2", Action: "use"},
	}
	if res := ValidateK8sAdmission(crossTeam); !res.Allowed {
		t.Fatalf("expected approved cross-team refs to pass, got %v", res.Violations)
	}

	// Service selector must enforce team-id and environment-id.
	svcBad := domain.K8sAdmissionInput{
		ProjectID: "proj-1", TeamID: "team-1", ApplicationID: "app-1", EnvironmentID: "env-prod",
		Kind:   "Service",
		Labels: baseLabels,
		Service: &domain.K8sServiceInput{
			Selector: map[string]string{LabelTeamID: "team-1"},
		},
	}
	if res := ValidateK8sAdmission(svcBad); res.Allowed {
		t.Fatal("expected service missing environment-id selector to be rejected")
	}
	svcBad.Service.Selector[LabelEnvironmentID] = "env-prod"
	if res := ValidateK8sAdmission(svcBad); !res.Allowed {
		t.Fatalf("expected valid service to pass, got %v", res.Violations)
	}
}

func TestDockerAdmissionValidation(t *testing.T) {
	valid := domain.DockerAdmissionInput{
		ProjectID:         "proj-1",
		TeamID:            "team-1",
		ContainerName:     "web-1",
		Image:             "nginx:1.27",
		NetworkMode:       "bridge",
		ApprovedHostPaths: []string{"/srv/saillet/proj-1/data"},
		Mounts: []domain.DockerMountInput{
			{Type: "bind", Source: "/srv/saillet/proj-1/data/uploads", Target: "/app/uploads", OwnerProjectID: "proj-1"},
			{Type: "volume", Source: "proj1-cache", Target: "/cache", OwnerProjectID: "proj-1"},
		},
		Networks: []domain.DockerNetworkInput{
			{Name: "proj-1-net", OwnerProjectID: "proj-1"},
		},
		PortBindings: []domain.DockerPortBinding{
			{HostPort: 8081, ContainerPort: 80, Protocol: "tcp"},
		},
		UsedHostPorts: []int{8080, 9090},
	}
	if res := ValidateDockerAdmission(valid); !res.Allowed {
		t.Fatalf("expected valid docker admission to pass, got %v", res.Violations)
	}

	// Socket, root/etc/proc/sys mounts, privileged, host namespaces, dangerous caps, cross-project & port conflicts.
	badCases := []struct {
		name string
		in   domain.DockerAdmissionInput
	}{
		{
			name: "docker socket",
			in: domain.DockerAdmissionInput{
				ProjectID: "proj-1",
				Mounts:    []domain.DockerMountInput{{Type: "bind", Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}},
			},
		},
		{
			name: "run docker socket",
			in: domain.DockerAdmissionInput{
				ProjectID: "proj-1",
				Mounts:    []domain.DockerMountInput{{Type: "bind", Source: "/run/docker.sock", Target: "/run/docker.sock"}},
			},
		},
		{
			name: "host root and etc and proc and sys",
			in: domain.DockerAdmissionInput{
				ProjectID:         "proj-1",
				ApprovedHostPaths: []string{"/"},
				Mounts: []domain.DockerMountInput{
					{Type: "bind", Source: "/", Target: "/host"},
					{Type: "bind", Source: "/etc/shadow", Target: "/shadow"},
					{Type: "bind", Source: "/proc/1", Target: "/p"},
					{Type: "bind", Source: "/sys/kernel", Target: "/s"},
				},
			},
		},
		{
			name: "unapproved host path",
			in: domain.DockerAdmissionInput{
				ProjectID:         "proj-1",
				ApprovedHostPaths: []string{"/srv/saillet/proj-1"},
				Mounts:            []domain.DockerMountInput{{Type: "bind", Source: "/opt/other", Target: "/data"}},
			},
		},
		{
			name: "privileged and host namespaces and caps",
			in: domain.DockerAdmissionInput{
				ProjectID:       "proj-1",
				Privileged:      true,
				NetworkMode:     "host",
				PidMode:         "host",
				IpcMode:         "host",
				CapabilitiesAdd: []string{"CAP_SYS_ADMIN", "NET_ADMIN"},
			},
		},
		{
			name: "cross-project volume, volumes-from, and network",
			in: domain.DockerAdmissionInput{
				ProjectID:   "proj-1",
				Mounts:      []domain.DockerMountInput{{Type: "volume", Source: "p2-vol", Target: "/v", OwnerProjectID: "proj-2"}},
				VolumesFrom: []domain.DockerVolumeFromInput{{Container: "p2-c", OwnerProjectID: "proj-2"}},
				Networks:    []domain.DockerNetworkInput{{Name: "p2-net", OwnerProjectID: "proj-2"}},
			},
		},
		{
			name: "port conflict",
			in: domain.DockerAdmissionInput{
				ProjectID:     "proj-1",
				PortBindings:  []domain.DockerPortBinding{{HostPort: 8080, ContainerPort: 80}},
				UsedHostPorts: []int{8080},
			},
		},
	}

	for _, tc := range badCases {
		res := ValidateDockerAdmission(tc.in)
		if res.Allowed || len(res.Violations) == 0 {
			t.Fatalf("expected docker case %q to be rejected", tc.name)
		}
	}
}
