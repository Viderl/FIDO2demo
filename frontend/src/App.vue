<script setup>
import { onMounted, ref } from 'vue'

const username = ref('')
const currentUser = ref('')
const message = ref('')
const busy = ref(false)

function decode(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '=')), c => c.charCodeAt(0))
}

function encode(value) {
  return btoa(String.fromCharCode(...new Uint8Array(value)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function post(path, body) {
  const response = await fetch(`/api/passkey/${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  })
  if (!response.ok) {
    const data = await response.json().catch(() => null)
    throw new Error(data?.message || `伺服器錯誤 (${response.status})`)
  }
  return response.status === 204 ? null : response.json()
}

function serialize(credential) {
  const response = credential.response
  const data = {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: { clientDataJSON: encode(response.clientDataJSON) }
  }
  if (response.attestationObject) {
    data.response.attestationObject = encode(response.attestationObject)
    data.response.transports = response.getTransports ? response.getTransports() : []
  } else {
    data.response.authenticatorData = encode(response.authenticatorData)
    data.response.signature = encode(response.signature)
    data.response.userHandle = response.userHandle ? encode(response.userHandle) : null
  }
  return data
}

async function run(action) {
  if (!window.isSecureContext || !window.PublicKeyCredential) {
    message.value = '此瀏覽器不支援 WebAuthn，請使用 localhost 或 HTTPS。'
    return
  }
  busy.value = true
  message.value = ''
  try {
    const { ceremonyId, options } = await post(`${action}/options`, { username: username.value })
    options.challenge = decode(options.challenge)
    let credential
    if (action === 'register') {
      options.user.id = decode(options.user.id)
      options.excludeCredentials?.forEach(item => { item.id = decode(item.id) })
      credential = await navigator.credentials.create({ publicKey: options })
    } else {
      options.allowCredentials?.forEach(item => { item.id = decode(item.id) })
      credential = await navigator.credentials.get({ publicKey: options })
    }
    if (!credential) throw new Error('未取得通行金鑰，請重試。')
    const result = await post(action, { ceremonyId, credential: serialize(credential) })
    if (action === 'login') currentUser.value = result.username
    message.value = action === 'register' ? result.message : '登入成功。'
  } catch (error) {
    message.value = error.name === 'NotAllowedError' ? '操作已取消或逾時，請重試。' : error.message
  } finally {
    busy.value = false
  }
}

async function logout() {
  busy.value = true
  try {
    await post('logout', {})
    currentUser.value = ''
    message.value = '已登出。'
  } catch (error) {
    message.value = error.message
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  try {
    const response = await fetch('/api/passkey/me')
    if (response.ok) currentUser.value = (await response.json()).username
    else if (response.status !== 401) message.value = `無法取得登入狀態 (${response.status})`
  } catch {
    message.value = '無法連線伺服器。'
  }
})
</script>

<template>
  <main>
    <div class="card">
      <p class="eyebrow">FIDO2 · WEBAUTHN</p>
      <h1>通行金鑰示範</h1>
      <p class="description">使用裝置的指紋、臉部辨識、PIN 或安全金鑰，免密碼登入。</p>
      <template v-if="currentUser">
        <p>目前登入：<strong>{{ currentUser }}</strong></p>
        <button :disabled="busy" @click="logout">登出</button>
      </template>
      <template v-else>
        <label for="username">帳號</label>
        <input id="username" v-model="username" maxlength="64" autocomplete="username webauthn" placeholder="輸入帳號">
        <div class="actions">
          <button :disabled="busy || !username.trim()" @click="run('register')">註冊通行金鑰</button>
          <button class="secondary" :disabled="busy || !username.trim()" @click="run('login')">登入</button>
        </div>
      </template>
      <p v-if="message" class="message" role="status">{{ message }}</p>
      <p class="hint">此網站為概念驗證，僅供測試使用。</p>
    </div>
  </main>
</template>
