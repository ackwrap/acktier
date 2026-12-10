<script setup>
import { ref } from 'vue';
const props = defineProps({bridge:Object,t:Object});
const editing=ref(false), busy=ref(false), error=ref('');
const enabled=ref(false), direct=ref(false), feed=ref(''), custom=ref('[]');
async function edit() {
  busy.value=true;
  error.value='';
  try {
    let result;
    if (editing.value) {
      const entries=JSON.parse(custom.value);
      if (!Array.isArray(entries)) throw new Error('Expected a JSON array');
      result=await props.bridge.setExitPublication({enabled:enabled.value,allowDirect:direct.value,feed:feed.value.trim(),custom:entries});
    } else {
      result=await props.bridge.exitPublication();
    }
    if(typeof result?.enabled!=='boolean') throw new Error(result?.error || props.t.choiceNotConfirmed);
    enabled.value=result.enabled;
    direct.value=result.allowDirect;
    feed.value=result.feed || '';
    custom.value=JSON.stringify(result.custom || [],null,2);
    editing.value=!editing.value;
  } catch(e) { error.value=e.message; }
  finally { busy.value=false; }
}
</script>
<template>
  <section class="sheet"><div class="pane-block">
    <h2 class="sec-heading">{{ t.choicePublish }}</h2>
    <fieldset v-if="editing" :disabled="busy">
      <label><input v-model="enabled" type="checkbox"> {{ t.choiceEnable }}</label>
      <label><input v-model="direct" type="checkbox"> {{ t.choiceDirect }}</label>
      <label>sub2proxy Feed <input v-model="feed" placeholder="auto" autocomplete="off"></label>
      <label>{{ t.choiceCustom }} (JSON)
        <textarea v-model="custom" rows="4" spellcheck="false" />
      </label>
      <small>[{"id":"office","name":"Office","url":"socks5://127.0.0.1:1080"}]</small>
    </fieldset>
    <span v-if="error" role="alert">{{ error }}</span>
    <button class="btn btn-sm" :disabled="busy" type="button" @click="edit">{{ editing ? t.choiceApply : t.exitBypassEdit }}</button>
  </div></section>
</template>
<style scoped>
fieldset {display:grid;gap:8px;border:0;padding:8px 0;min-width:0}
textarea {display:block;width:100%;box-sizing:border-box}
small {overflow-wrap:anywhere}
</style>
