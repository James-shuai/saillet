<script setup lang="ts">
import Icon from "./Icon.vue";
withDefaults(
  defineProps<{ title?: string; description?: string; icon?: string }>(),
  {
    title: "暂无数据",
    description: "完成配置后，相关资源将在这里显示。",
    icon: "Layers",
  },
);
</script>
<template>
  <div class="empty">
    <span class="empty-icon"><Icon :name="icon" :size="30" /></span
    ><strong>{{ title }}</strong>
    <p>{{ description }}</p>
    <slot />
  </div>
</template>
