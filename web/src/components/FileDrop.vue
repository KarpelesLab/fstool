<script setup>
import { ref } from 'vue'
import Icon from './Icon.vue'

defineProps({ disabled: Boolean, title: String, hint: String })
const emit = defineEmits(['select'])
const input = ref(null)
const over = ref(false)

function choose(files) {
  over.value = false
  if (files?.length) emit('select', files[0])
}
</script>

<template>
  <input ref="input" type="file" hidden @change="choose($event.target.files); $event.target.value = ''" />
  <button type="button" class="dropzone" :disabled="disabled" :class="{ dragover: over }"
          @click="input.click()" @dragover.prevent="over = true" @dragleave="over = false"
          @drop.prevent="!disabled && choose($event.dataTransfer.files)">
    <span class="drop-icon"><Icon name="open" /></span>
    <strong>{{ title }}</strong>
    <span class="drop-hint">{{ hint }}</span>
    <span class="primary-btn">Choose file</span>
  </button>
</template>
