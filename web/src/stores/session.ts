import { defineStore } from "pinia";
import { ref, watch } from "vue";
import { request, post, type User, type Project } from "../api/client";

const PROJECT_STORAGE_KEY = "saillet_selected_project";

function readSavedProjectId(): string {
  if (typeof window === "undefined") return "";
  try {
    return window.localStorage.getItem(PROJECT_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

function writeSavedProjectId(id: string) {
  if (typeof window === "undefined") return;
  try {
    if (id) window.localStorage.setItem(PROJECT_STORAGE_KEY, id);
    else window.localStorage.removeItem(PROJECT_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

export const useSession = defineStore("session", () => {
  const user = ref<User | null>(null),
    projects = ref<Project[]>([]),
    projectId = ref(readSavedProjectId()),
    loaded = ref(false);

  watch(projectId, writeSavedProjectId, { flush: "sync" });

  async function me() {
    try {
      user.value = await request("/auth/me");
    } catch {
      user.value = null;
    }
    loaded.value = true;
  }

  async function login(username: string, password: string) {
    user.value = await post("/auth/login", { username, password });
    loaded.value = true;
  }

  async function loadProjects() {
    const result = await request<{ items: Project[]; next_cursor: string }>(
      "/projects",
    );
    projects.value = result.items;
    if (!projects.value.some((p) => p.id === projectId.value)) {
      projectId.value = projects.value[0]?.id || "";
    }
    writeSavedProjectId(projectId.value);
  }

  async function logout() {
    await post("/auth/logout", {});
    user.value = null;
    projects.value = [];
    projectId.value = "";
  }

  return { user, projects, projectId, loaded, me, login, loadProjects, logout };
});
