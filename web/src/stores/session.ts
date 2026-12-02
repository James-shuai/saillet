import { defineStore } from "pinia";
import { ref } from "vue";
import { request, post, type User, type Project } from "../api/client";
export const useSession = defineStore("session", () => {
  const user = ref<User | null>(null),
    projects = ref<Project[]>([]),
    projectId = ref(""),
    loaded = ref(false);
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
    if (!projects.value.some((p) => p.id === projectId.value))
      projectId.value = projects.value[0]?.id || "";
  }
  async function logout() {
    await post("/auth/logout", {});
    user.value = null;
    projects.value = [];
    projectId.value = "";
  }
  return { user, projects, projectId, loaded, me, login, loadProjects, logout };
});
