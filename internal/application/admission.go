package application

import (
	"fmt"
	"path/filepath"
	"strings"

	"saillet/internal/domain"
)

const (
	LabelProjectID     = "platform.example.com/project-id"
	LabelTeamID        = "platform.example.com/team-id"
	LabelApplicationID = "platform.example.com/application-id"
	LabelEnvironmentID = "platform.example.com/environment-id"
)

var dangerousCapabilities = map[string]bool{
	"SYS_ADMIN":  true,
	"NET_ADMIN":  true,
	"ALL":        true,
	"SYS_PTRACE": true,
	"SYS_MODULE": true,
	"SYS_RAWIO":  true,
	"SYS_BOOT":   true,
	"MAC_ADMIN":  true,
}

func normalizeCap(c string) string {
	u := strings.ToUpper(strings.TrimSpace(c))
	return strings.TrimPrefix(u, "CAP_")
}

func normalizeK8sResourceType(rt string) string {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "configmap", "configmaps", "cm":
		return "configmap"
	case "secret", "secrets":
		return "secret"
	case "persistentvolumeclaim", "persistentvolumeclaims", "pvc":
		return "pvc"
	case "serviceaccount", "serviceaccounts", "sa":
		return "serviceaccount"
	case "imagepullsecret", "imagepullsecrets":
		return "imagepullsecret"
	default:
		return strings.ToLower(strings.TrimSpace(rt))
	}
}

func resolveOwnerTeam(explicitTeam, resType, name string, resourceTeamMap map[string]string) string {
	if strings.TrimSpace(explicitTeam) != "" {
		return strings.TrimSpace(explicitTeam)
	}
	if len(resourceTeamMap) == 0 || name == "" {
		return ""
	}
	rt := normalizeK8sResourceType(resType)
	for _, k := range []string{rt + "/" + name, rt + ":" + name, name} {
		if t, ok := resourceTeamMap[k]; ok {
			return strings.TrimSpace(t)
		}
	}
	return ""
}

func isApprovedCrossTeamRef(approved []domain.CrossTeamResourceRef, resType, name, ownerTeam string) bool {
	wantType := normalizeK8sResourceType(resType)
	for _, ref := range approved {
		refType := normalizeK8sResourceType(ref.ResourceType)
		if refType != wantType {
			// An approved secret may satisfy imagepullsecret if explicitly typed as secret or imagepullsecret.
			if !(wantType == "imagepullsecret" && refType == "secret") {
				continue
			}
		}
		if ref.Name != name {
			continue
		}
		if ref.OwnerTeamID != "" && ownerTeam != "" && ref.OwnerTeamID != ownerTeam {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(ref.Action))
		if act != "" && act != "use" && act != "reference" {
			continue
		}
		return true
	}
	return false
}

func checkOwnershipLabels(violations *[]string, scope string, labels map[string]string, projectID, teamID, appID, envID string, isRelease bool) {
	if labels == nil {
		*violations = append(*violations, fmt.Sprintf("%s missing ownership labels", scope))
		return
	}
	if labels[LabelProjectID] != projectID {
		*violations = append(*violations, fmt.Sprintf("%s label %s must equal %q", scope, LabelProjectID, projectID))
	}
	if labels[LabelTeamID] != teamID {
		*violations = append(*violations, fmt.Sprintf("%s label %s must equal %q", scope, LabelTeamID, teamID))
	}
	if isRelease {
		if labels[LabelApplicationID] != appID {
			*violations = append(*violations, fmt.Sprintf("%s label %s must equal %q", scope, LabelApplicationID, appID))
		}
		if labels[LabelEnvironmentID] != envID {
			*violations = append(*violations, fmt.Sprintf("%s label %s must equal %q", scope, LabelEnvironmentID, envID))
		}
	}
}

// ValidateK8sAdmission enforces K8s ownership, PodSpec security, Service selector, and cross-team rules.
func ValidateK8sAdmission(input domain.K8sAdmissionInput) domain.AdmissionDecision {
	var violations []string

	projectID := strings.TrimSpace(input.ProjectID)
	teamID := strings.TrimSpace(input.TeamID)
	appID := strings.TrimSpace(input.ApplicationID)
	envID := strings.TrimSpace(input.EnvironmentID)
	kind := strings.ToLower(strings.TrimSpace(input.Kind))
	isRelease := input.IsRelease || appID != "" || envID != ""

	if projectID == "" || teamID == "" {
		violations = append(violations, "project_id and team_id are required")
	}
	if kind == "" {
		violations = append(violations, "kind is required")
	}
	if isRelease && (appID == "" || envID == "") {
		violations = append(violations, "release workloads require both application_id and environment_id")
	}

	// Immutable ownership labels on controller metadata.
	checkOwnershipLabels(&violations, "metadata", input.Labels, projectID, teamID, appID, envID, isRelease)

	// Reject ownership mutation on update/patch.
	for _, key := range []string{LabelProjectID, LabelTeamID, LabelApplicationID, LabelEnvironmentID} {
		if oldVal, exists := input.ExistingLabels[key]; exists {
			if input.Labels == nil || input.Labels[key] != oldVal {
				violations = append(violations, fmt.Sprintf("ownership label %s is immutable", key))
			}
		}
	}

	// Pod template metadata for workload controllers.
	switch kind {
	case "deployment", "statefulset", "daemonset", "job":
		checkOwnershipLabels(&violations, "spec.template.metadata", input.TemplateLabels, projectID, teamID, appID, envID, isRelease)
	case "cronjob":
		checkOwnershipLabels(&violations, "spec.jobTemplate.metadata", input.JobTemplateLabels, projectID, teamID, appID, envID, isRelease)
		checkOwnershipLabels(&violations, "spec.jobTemplate.spec.template.metadata", input.TemplateLabels, projectID, teamID, appID, envID, isRelease)
	}

	// Non-admins cannot create RBAC, ServiceAccount, Endpoints, or cluster-scoped resources.
	if !input.IsClusterAdmin {
		switch kind {
		case "role", "rolebinding", "clusterrole", "clusterrolebinding", "serviceaccount",
			"persistentvolume", "node", "customresourcedefinition", "crd", "endpoints", "endpointslice":
			violations = append(violations, fmt.Sprintf("non-admin cannot manage %s resources", input.Kind))
		}
	}

	// Service selector must bind to team-id (and environment-id when environment-scoped).
	if kind == "service" {
		if input.Service == nil || input.Service.Selector == nil {
			violations = append(violations, "service requires selector with team ownership")
		} else {
			if input.Service.Selector[LabelTeamID] != teamID {
				violations = append(violations, fmt.Sprintf("service selector must include %s=%s", LabelTeamID, teamID))
			}
			if envID != "" && input.Service.Selector[LabelEnvironmentID] != envID {
				violations = append(violations, fmt.Sprintf("service selector must include %s=%s", LabelEnvironmentID, envID))
			}
		}
	}

	isWorkloadKind := kind == "pod" || kind == "deployment" || kind == "statefulset" || kind == "daemonset" || kind == "job" || kind == "cronjob"
	if isWorkloadKind && input.PodSpec == nil {
		violations = append(violations, "pod_spec is required for workload resources")
	}

	if ps := input.PodSpec; ps != nil {
		if !input.IsClusterAdmin && !input.AllowAutomountServiceAccountToken {
			if ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken {
				violations = append(violations, "automountServiceAccountToken must be explicitly false for non-admin workloads")
			}
		}
		if ps.HostNetwork {
			violations = append(violations, "hostNetwork is forbidden")
		}
		if ps.HostPID {
			violations = append(violations, "hostPID is forbidden")
		}
		if ps.HostIPC {
			violations = append(violations, "hostIPC is forbidden")
		}

		// ServiceAccount cross-team check.
		if ps.ServiceAccountName != "" {
			saTeam := resolveOwnerTeam(ps.ServiceAccountTeamID, "serviceaccount", ps.ServiceAccountName, input.ResourceTeamMap)
			if saTeam != "" && saTeam != teamID && !isApprovedCrossTeamRef(input.ApprovedCrossTeamRefs, "serviceaccount", ps.ServiceAccountName, saTeam) {
				violations = append(violations, fmt.Sprintf("cross-team serviceAccount %q (team %s) requires explicit use approval", ps.ServiceAccountName, saTeam))
			}
		}

		// Volumes: forbid hostPath and unapproved cross-team ConfigMap/Secret/PVC.
		for _, vol := range ps.Volumes {
			vt := normalizeK8sResourceType(vol.Type)
			if vt == "hostpath" || vol.HostPath != "" {
				violations = append(violations, fmt.Sprintf("volume %q uses forbidden hostPath", vol.Name))
				continue
			}
			if vt == "configmap" || vt == "secret" || vt == "pvc" {
				target := vol.TargetName
				if target == "" {
					target = vol.Name
				}
				ownerTeam := resolveOwnerTeam(vol.OwnerTeamID, vt, target, input.ResourceTeamMap)
				if ownerTeam != "" && ownerTeam != teamID && !isApprovedCrossTeamRef(input.ApprovedCrossTeamRefs, vt, target, ownerTeam) {
					violations = append(violations, fmt.Sprintf("cross-team %s volume %q (team %s) requires explicit use approval", vt, target, ownerTeam))
				}
			}
		}

		// ImagePullSecrets cross-team check.
		for _, ips := range ps.ImagePullSecrets {
			ownerTeam := resolveOwnerTeam(ips.OwnerTeamID, "imagepullsecret", ips.Name, input.ResourceTeamMap)
			if ownerTeam == "" {
				ownerTeam = resolveOwnerTeam("", "secret", ips.Name, input.ResourceTeamMap)
			}
			if ownerTeam != "" && ownerTeam != teamID && !isApprovedCrossTeamRef(input.ApprovedCrossTeamRefs, "imagepullsecret", ips.Name, ownerTeam) {
				violations = append(violations, fmt.Sprintf("cross-team imagePullSecret %q (team %s) requires explicit use approval", ips.Name, ownerTeam))
			}
		}

		// Containers, InitContainers, EphemeralContainers.
		allContainers := make([]domain.K8sContainerInput, 0, len(ps.Containers)+len(ps.InitContainers)+len(ps.EphemeralContainers))
		allContainers = append(allContainers, ps.Containers...)
		allContainers = append(allContainers, ps.InitContainers...)
		allContainers = append(allContainers, ps.EphemeralContainers...)
		for _, c := range allContainers {
			if c.Privileged {
				violations = append(violations, fmt.Sprintf("container %q cannot run privileged", c.Name))
			}
			for _, capName := range c.CapabilitiesAdd {
				norm := normalizeCap(capName)
				if dangerousCapabilities[norm] {
					violations = append(violations, fmt.Sprintf("container %q requests forbidden capability %s", c.Name, norm))
				}
			}
			if len(c.HostDevices) > 0 {
				violations = append(violations, fmt.Sprintf("container %q cannot mount host devices", c.Name))
			}
			for _, ref := range append(append([]domain.K8sEnvRefInput{}, c.EnvFrom...), c.EnvValueFrom...) {
				rt := normalizeK8sResourceType(ref.Kind)
				ownerTeam := resolveOwnerTeam(ref.OwnerTeamID, rt, ref.Name, input.ResourceTeamMap)
				if ownerTeam != "" && ownerTeam != teamID && !isApprovedCrossTeamRef(input.ApprovedCrossTeamRefs, rt, ref.Name, ownerTeam) {
					violations = append(violations, fmt.Sprintf("container %q cross-team %s env ref %q (team %s) requires explicit use approval", c.Name, rt, ref.Name, ownerTeam))
				}
			}
		}
	}

	normalized := map[string]string{}
	if projectID != "" {
		normalized[LabelProjectID] = projectID
	}
	if teamID != "" {
		normalized[LabelTeamID] = teamID
	}
	if appID != "" {
		normalized[LabelApplicationID] = appID
	}
	if envID != "" {
		normalized[LabelEnvironmentID] = envID
	}

	return domain.AdmissionDecision{
		Allowed:          len(violations) == 0,
		Violations:       violations,
		NormalizedLabels: normalized,
	}
}

func isForbiddenDockerSource(cleanSource string) (bool, string) {
	lower := strings.ToLower(cleanSource)
	if cleanSource == "/var/run/docker.sock" || cleanSource == "/run/docker.sock" || strings.HasSuffix(lower, "/docker.sock") || lower == "docker.sock" {
		return true, "docker socket mount is forbidden"
	}
	forbiddenExact := map[string]bool{
		"/":        true,
		"/etc":     true,
		"/proc":    true,
		"/sys":     true,
		"/dev":     true,
		"/boot":    true,
		"/root":    true,
		"/var/run": true,
		"/run":     true,
	}
	if forbiddenExact[cleanSource] {
		return true, fmt.Sprintf("host sensitive path %q is forbidden", cleanSource)
	}
	for _, prefix := range []string{"/etc/", "/proc/", "/sys/", "/dev/", "/boot/", "/root/", "/var/run/", "/run/"} {
		if strings.HasPrefix(cleanSource, prefix) {
			return true, fmt.Sprintf("host sensitive path %q is forbidden", cleanSource)
		}
	}
	return false, ""
}

func isPathApproved(cleanSource string, approvedPaths []string) bool {
	for _, raw := range approvedPaths {
		ap := filepath.Clean(strings.TrimSpace(raw))
		if ap == "" || ap == "." || !strings.HasPrefix(ap, "/") {
			continue
		}
		if bad, _ := isForbiddenDockerSource(ap); bad {
			continue
		}
		if cleanSource == ap || strings.HasPrefix(cleanSource, ap+"/") {
			return true
		}
	}
	return false
}

func isDangerousDockerDevice(dev string) bool {
	d := strings.ToLower(strings.TrimSpace(dev))
	for _, prefix := range []string{"/dev/mem", "/dev/kmem", "/dev/sd", "/dev/vd", "/dev/hd", "/dev/nvme", "/dev/disk", "/dev/loop", "/dev/fuse", "/dev/kvm"} {
		if strings.HasPrefix(d, prefix) {
			return true
		}
	}
	return false
}

// ValidateDockerAdmission enforces Docker container admission rules.
func ValidateDockerAdmission(input domain.DockerAdmissionInput) domain.AdmissionDecision {
	var violations []string

	projectID := strings.TrimSpace(input.ProjectID)
	if projectID == "" {
		violations = append(violations, "project_id is required")
	}

	if input.Privileged {
		violations = append(violations, "privileged container is forbidden")
	}
	if strings.EqualFold(strings.TrimSpace(input.NetworkMode), "host") {
		violations = append(violations, "host network mode is forbidden")
	}
	if strings.EqualFold(strings.TrimSpace(input.PidMode), "host") {
		violations = append(violations, "host pid mode is forbidden")
	}
	if strings.EqualFold(strings.TrimSpace(input.IpcMode), "host") {
		violations = append(violations, "host ipc mode is forbidden")
	}

	for _, capName := range input.CapabilitiesAdd {
		norm := normalizeCap(capName)
		if dangerousCapabilities[norm] {
			violations = append(violations, fmt.Sprintf("forbidden capability %s", norm))
		}
	}

	for _, dev := range input.Devices {
		if !input.IsAdmin || isDangerousDockerDevice(dev) {
			violations = append(violations, fmt.Sprintf("host device %q is forbidden", dev))
		}
	}

	for _, m := range input.Mounts {
		rawSrc := strings.TrimSpace(m.Source)
		if rawSrc == "" {
			violations = append(violations, "mount source is required")
			continue
		}
		cleanSrc := filepath.Clean(rawSrc)
		if bad, reason := isForbiddenDockerSource(cleanSrc); bad {
			violations = append(violations, reason)
			continue
		}
		isBind := strings.EqualFold(strings.TrimSpace(m.Type), "bind") || strings.HasPrefix(rawSrc, "/")
		if isBind && !isPathApproved(cleanSrc, input.ApprovedHostPaths) {
			violations = append(violations, fmt.Sprintf("host mount path %q is not in approved_host_paths", cleanSrc))
		}
		if m.OwnerProjectID != "" && m.OwnerProjectID != projectID && !m.Shared {
			violations = append(violations, fmt.Sprintf("cross-project volume/mount %q belongs to project %s", rawSrc, m.OwnerProjectID))
		}
	}

	for _, vf := range input.VolumesFrom {
		if vf.OwnerProjectID != "" && vf.OwnerProjectID != projectID {
			violations = append(violations, fmt.Sprintf("cross-project volumes-from container %q belongs to project %s", vf.Container, vf.OwnerProjectID))
		}
	}

	for _, net := range input.Networks {
		if strings.EqualFold(strings.TrimSpace(net.Name), "host") {
			violations = append(violations, "host network is forbidden")
			continue
		}
		if net.OwnerProjectID != "" && net.OwnerProjectID != projectID && !net.Shared {
			violations = append(violations, fmt.Sprintf("cross-project network %q belongs to project %s", net.Name, net.OwnerProjectID))
		}
	}

	usedPorts := make(map[int]bool, len(input.UsedHostPorts))
	for _, p := range input.UsedHostPorts {
		usedPorts[p] = true
	}
	seenBindings := map[string]bool{}
	for _, pb := range input.PortBindings {
		if pb.HostPort < 1 || pb.HostPort > 65535 {
			violations = append(violations, fmt.Sprintf("invalid host port %d", pb.HostPort))
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(pb.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if usedPorts[pb.HostPort] {
			violations = append(violations, fmt.Sprintf("host port %d is already in use", pb.HostPort))
		}
		key := fmt.Sprintf("%d/%s", pb.HostPort, proto)
		if seenBindings[key] {
			violations = append(violations, fmt.Sprintf("duplicate host port binding %s", key))
		}
		seenBindings[key] = true
	}

	return domain.AdmissionDecision{
		Allowed:    len(violations) == 0,
		Violations: violations,
	}
}
