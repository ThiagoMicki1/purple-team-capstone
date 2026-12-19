const assert = require('node:assert/strict')
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function waitReady () {
  for (let i = 0; i < 60; i++) {
    try {
      const response = await fetch('http://127.0.0.1:3000/')
      if (response.status < 500) return
    } catch {}
    await sleep(1000)
  }
  throw new Error('app readiness timeout')
}

async function search (label, query) {
  const url = `http://127.0.0.1:3000/rest/products/search?q=${encodeURIComponent(query)}`
  const response = await fetch(url)
  await response.arrayBuffer()
  assert.equal(response.status, 200, `${label} search status`)
  console.log(`${label}_status=${response.status}`)
  await sleep(700)
}

async function xssSignals () {
  await new Promise((resolve, reject) => {
    const ws = new WebSocket('ws://127.0.0.1:3000/socket.io/?EIO=4&transport=websocket')
    let connected = false
    const timer = setTimeout(() => { ws.close(); reject(new Error('socket connect timeout')) }, 6000)
    ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('socket connection failed')) })
    ws.addEventListener('message', async message => {
      const packet = String(message.data)
      if (packet.startsWith('0')) { ws.send('40'); return }
      if (packet.startsWith('2')) { ws.send('3'); return }
      if (connected || !packet.startsWith('40')) return
      connected = true
      ws.send(`42${JSON.stringify(['verifyLocalXssChallenge', 'ordinary search text'])}`)
      console.log('xss_ordinary_control=sent')
      await sleep(700)
      ws.send(`42${JSON.stringify(['verifyLocalXssChallenge', '<script>console.log("phase5-xss-probe")</script>'])}`)
      console.log('xss_inert_markup_probe=sent')
      await sleep(700)
      clearTimeout(timer)
      ws.close()
      resolve()
    })
  })
}

;(async () => {
  await waitReady()
  await search('sqli_ordinary_control', 'Notebook')
  await search('sqli_inert_false_condition', "') OR 1=2) -- phase5-sqli-probe")
  await xssSignals()
  await sleep(700)
})().catch(error => { console.error(error.message); process.exitCode = 1 })
