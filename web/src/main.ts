import { createApp } from "vue";
import { createPinia } from "pinia";
import {
  ElDialog,
  ElDrawer,
  ElDropdown,
  ElDropdownMenu,
  ElDropdownItem,
  ElInput,
  ElInputNumber,
  ElOption,
  ElSelect,
  ElSwitch,
  ElTooltip,
} from "element-plus";
import "element-plus/es/components/dialog/style/css";
import "element-plus/es/components/drawer/style/css";
import "element-plus/es/components/dropdown/style/css";
import "element-plus/es/components/input/style/css";
import "element-plus/es/components/input-number/style/css";
import "element-plus/es/components/select/style/css";
import "element-plus/es/components/option/style/css";
import "element-plus/es/components/switch/style/css";
import "element-plus/es/components/tooltip/style/css";
import "element-plus/es/components/message/style/css";
import "element-plus/es/components/message-box/style/css";
import "element-plus/theme-chalk/dark/css-vars.css";
import App from "./App.vue";
import { router } from "./router";
import { initTheme } from "./utils/theme";
import "./style.css";

initTheme();
const app = createApp(App).use(createPinia()).use(router);
app
  .use(ElDialog)
  .use(ElDrawer)
  .use(ElDropdown)
  .use(ElDropdownMenu)
  .use(ElDropdownItem)
  .use(ElInput)
  .use(ElInputNumber)
  .use(ElSelect)
  .use(ElOption)
  .use(ElSwitch)
  .use(ElTooltip)
  .mount("#app");
