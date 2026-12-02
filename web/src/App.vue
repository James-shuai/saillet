<script setup lang="ts">
import { computed } from "vue";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import enUs from "element-plus/es/locale/lang/en";
import { isZh } from "./utils/i18n";

const elLocale = computed(() => (isZh.value ? zhCn : enUs));
</script>
<template>
  <el-config-provider :locale="elLocale">
    <router-view />
  </el-config-provider>
</template>
