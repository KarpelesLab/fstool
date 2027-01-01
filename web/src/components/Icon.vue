<script setup>
defineProps({ name: String })
const paths = {
  logo: 'M3 6.5 12 2l9 4.5-9 4.6-9-4.6ZM3 12l9 4.6 9-4.6M3 17.5l9 4.5 9-4.5',
  inspect: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM16 16l5 5',
  archive: 'M3 3h18v5H3zM5 8v13h14V8M9 12h6',
  repack: 'M3 7h17l-4-4m4 4-4 4M21 17H4l4-4m-4 4 4 4',
  build: 'M2 14h20v6H2zM2 14l4-10h12l4 10M6 17h.1M10 17h.1',
  file: 'M5 2h9l5 5v15H5zM14 2v6h5M9 13h6M9 17h4',
  folder: 'M2 5h8l2 3h10v12H2z',
  add: 'M12 5v14M5 12h14',
  open: 'M3 14v6h18v-6M12 16V3m-5 5 5-5 5 5',
  save: 'M3 15v5h18v-5M12 3v12m-5-5 5 5 5-5',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3m-4 5v2',
  close: 'M6 6l12 12M6 18 18 6',
  external: 'M7 17 18 6M7 6h11v11',
}
</script>

<template>
  <svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor"
       stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path :d="paths[name]" />
  </svg>
</template>
