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

async function main () {
  await waitReady()
  await new Promise((resolve, reject) => {
    const cases = [
      ['plain', 'ordinary product search'],
      ['apostrophe', "O'Brien notebook"],
      ['unicode', 'café crème'],
      ['technical', 'C++ API UTF-8'],
      ['empty', ''],
      ['missing', null],
      ['at_target_limit', 'a'.repeat(2038)],
      ['over_target_limit', 'a'.repeat(2039)]
    ]
    assert.equal(Buffer.byteLength('/search?q=' + encodeURIComponent(cases[6][1]), 'utf8'), 2048)
    assert.equal(Buffer.byteLength('/search?q=' + encodeURIComponent(cases[7][1]), 'utf8'), 2049)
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
      for (const [name, value] of cases) {
        ws.send(`42${JSON.stringify(['verifyLocalXssChallenge', value])}`)
        console.log(`case_sent=${name}`)
        await sleep(700)
      }
      clearTimeout(timer)
      ws.close()
      resolve()
    })
  })
}

main().catch(error => { console.error(error.message); process.exitCode = 1 })
