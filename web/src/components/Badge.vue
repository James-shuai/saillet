<script setup lang="ts">
import { computed } from "vue";
import { tLabel } from "../utils/labels";

const props = withDefaults(defineProps<{ text: string; tone?: string }>(), { tone: "muted" });
const displayText = computed(() => tLabel(props.text));
</script>
<template>
  <span :class="['badge', tone]"><span class="status-dot" />{{ displayText }}</span>
</template>
