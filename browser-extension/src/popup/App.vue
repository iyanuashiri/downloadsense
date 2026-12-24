<template>
  <div class="wrap">
    <h1>DownloadSense</h1>
    <p class="sub">{{ events.length }} downloads logged locally. No cloud yet.</p>
    <div v-if="!events.length" class="empty">
      Download anything to see source + risk here.
    </div>
    <div v-for="(ev, i) in events" :key="i" :class="['card', 'risk-' + ev.risk]">
      <b>{{ ev.filename }}</b> [{{ ev.risk }}]<br />
      <span class="small">{{ ev.ai_explanation }}</span><br />
      <span class="small">{{ ev.host_domain }} via {{ ev.referrer_domain }}</span>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from "vue";

const events = ref([]);

onMounted(() => {
  chrome.storage.local.get("events", (res) => {
    events.value = res.events || [];
  });
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.events) events.value = changes.events.newValue;
  });
});
</script>

<style scoped>
.wrap { padding: 12px; }
h1 { font-size: 15px; margin: 0 0 4px; }
.sub { color: #555; font-size: 12px; margin: 0 0 8px; }
.empty { color: #555; font-size: 13px; }
.card { border: 1px solid #ddd; border-radius: 8px; padding: 8px; margin-bottom: 8px; }
.risk-low { border-left: 5px solid #0a0; }
.risk-medium { border-left: 5px solid #e80; }
.risk-high { border-left: 5px solid #d00; }
.small { color: #333; font-size: 12px; white-space: pre-wrap; }
</style>
