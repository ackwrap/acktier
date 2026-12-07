<script setup>
import { reactive, ref, useId } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';

defineProps({
  t: { type: Object, required: true },
  canJoin: Boolean,
  canSaveTrust: Boolean,
  canPair: Boolean,
  allowInsecureHttp: Boolean,
  pairingBusy: Boolean,
  isNonLoopbackHttp: { type: Function, required: true },
});

const emit = defineEmits(['submit-join', 'submit-trust', 'submit-pair']);

const uid = useId();
const joinDialogRef = ref(null);
const trustDialogRef = ref(null);
const pairDialogRef = ref(null);
const closeJoin = useDialogClose(joinDialogRef);
const closeTrust = useDialogClose(trustDialogRef);
const closePair = useDialogClose(pairDialogRef);

const joinForm = reactive({ serverUrl: '', authKey: '', hostname: '' });
const trustText = ref('');
const pairForm = reactive({ serverUrl: '', code: '' });

function openJoin({ serverUrl = '', hostname = '' } = {}) {
  joinForm.serverUrl = serverUrl;
  joinForm.hostname = hostname;
  joinForm.authKey = '';
  joinDialogRef.value?.showModal();
}

function openTrust() {
  trustDialogRef.value?.showModal();
}

function openPair(serverUrl = '') {
  pairForm.serverUrl = serverUrl;
  pairForm.code = '';
  pairDialogRef.value?.showModal();
}

defineExpose({ openJoin, closeJoin, openTrust, closeTrust, openPair, closePair });
</script>

<template>
  <!-- Native Modal 1: Quick Join -->
  <dialog
    v-if="canJoin"
    ref="joinDialogRef"
    class="cockpit-dialog"
    closedby="any"
    :aria-labelledby="`${uid}-join`"
  >
    <form class="dialog-inner" @submit.prevent="emit('submit-join', { ...joinForm })">
      <h1 :id="`${uid}-join`" class="dialog-title">{{ t.dlgJoinTitle }}</h1>
      <div class="field-group">
        <label class="field-label" :for="`${uid}-join-srv`">{{ t.lblServerUrl }}</label>
        <input :id="`${uid}-join-srv`" v-model="joinForm.serverUrl" type="url" class="field-input" autofocus required placeholder="https://ctrl.example.com" />
        <p v-if="!allowInsecureHttp && isNonLoopbackHttp(joinForm.serverUrl)" class="sec-desc" style="color:var(--warn)">{{ t.joinHttpBlocked }}</p>
      </div>
      <div class="field-group">
        <label class="field-label" :for="`${uid}-join-key`">{{ t.joinCodeOptional }}</label>
        <input :id="`${uid}-join-key`" v-model.trim="joinForm.authKey" type="password" class="field-input" autocomplete="off" placeholder="ak_live_..." />
        <p v-if="!joinForm.authKey" class="sec-desc">{{ t.joinNoCodeHint }}</p>
      </div>
      <div class="field-group">
        <label class="field-label" :for="`${uid}-join-host`">{{ t.lblHostname }}</label>
        <input :id="`${uid}-join-host`" v-model="joinForm.hostname" type="text" class="field-input" />
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeJoin">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary">{{ joinForm.authKey ? t.dlgConfirm : t.joinRequest }}</button>
      </div>
    </form>
  </dialog>

  <!-- Native Modal 2: Owner Trust -->
  <dialog
    v-if="canSaveTrust"
    ref="trustDialogRef"
    class="cockpit-dialog"
    closedby="any"
    :aria-labelledby="`${uid}-trust`"
  >
    <form class="dialog-inner" @submit.prevent="emit('submit-trust', trustText)">
      <h1 :id="`${uid}-trust`" class="dialog-title">{{ t.dlgTrustTitle }}</h1>
      <p class="sec-desc">{{ t.dlgTrustDesc }}</p>
      <textarea
        v-model="trustText"
        rows="8"
        class="field-textarea mono"
        autofocus
        placeholder='{"ownerPublicKey":"...","version":1}'
      ></textarea>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeTrust">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary">{{ t.dlgSaveTrust }}</button>
      </div>
    </form>
  </dialog>

  <!-- Native Modal 3: Pair as Trusted Node -->
  <dialog
    v-if="canPair"
    ref="pairDialogRef"
    class="cockpit-dialog"
    closedby="any"
    :aria-labelledby="`${uid}-pair`"
  >
    <form class="dialog-inner" @submit.prevent="emit('submit-pair', { ...pairForm })">
      <h1 :id="`${uid}-pair`" class="dialog-title">{{ t.tnUnpairedTitle }}</h1>
      <p class="sec-desc">{{ t.tnUnpairedDesc }}</p>
      <div class="field-group">
        <label class="field-label" :for="`${uid}-pair-srv`">{{ t.lblServerUrl }}</label>
        <input :id="`${uid}-pair-srv`" v-model="pairForm.serverUrl" type="url" class="field-input" required placeholder="https://mesh.example.com:8443" />
      </div>
      <div class="field-group">
        <label class="field-label" :for="`${uid}-pair-code`">{{ t.tnPairCode }}</label>
        <input :id="`${uid}-pair-code`" v-model="pairForm.code" type="text" class="field-input mono" autofocus required minlength="32" maxlength="64" placeholder="32-character code from /admin/" />
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closePair">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="pairingBusy">
          {{ pairingBusy ? t.tnPairing : t.tnPairBtn }}
        </button>
      </div>
    </form>
  </dialog>
</template>
