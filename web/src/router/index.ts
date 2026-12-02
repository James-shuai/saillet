import { createRouter, createWebHistory } from "vue-router";
const Console = () => import("../views/Console.vue");
const Login = () => import("../views/Login.vue");
import { useSession } from "../stores/session";
export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", component: Login },
    { path: "/:pathMatch(.*)*", component: Console },
  ],
});
router.beforeEach(async (to) => {
  if (to.path.startsWith("/demo")) return true;
  const s = useSession();
  if (!s.loaded) await s.me();
  if (!s.user && to.path !== "/login") return "/login";
  if (s.user && to.path === "/login" && !s.user.must_change_password)
    return "/";
  if (s.user?.must_change_password && to.path !== "/login") return "/login";
  return true;
});
