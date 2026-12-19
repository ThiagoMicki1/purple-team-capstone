const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

const { createClamAvScanner } = require(path.resolve(process.cwd(), 'build/lib/clamavScanner.js'))
const { inspectSafeImage } = require(path.resolve(process.cwd(), 'build/lib/uploadPolicy.js'))

;(async () => {
  delete process.env.PURPLE_TEAM_EVENT_SECRET
  const scan = createClamAvScanner(process.env.CLAMAV_HOST || '127.0.0.1', Number(process.env.CLAMAV_PORT || 13310))
  const jpeg = fs.readFileSync(path.resolve(process.cwd(), 'test/files/validProfileImage.jpg'))
  const eicar = Buffer.from('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
  const cleanUpload = await inspectSafeImage({ file: { buffer: jpeg }, app: { locals: { uploadScanner: scan } } }, 'PT-UPLOAD-002')
  const trailingData = Buffer.concat([jpeg, Buffer.from('\n'), eicar])
  const trailingUpload = await inspectSafeImage({ file: { buffer: trailingData }, app: { locals: { uploadScanner: scan } } }, 'PT-UPLOAD-002')
  const result = {
    cleanJpegScan: await scan(jpeg),
    cleanJpegAccepted: cleanUpload.ok,
    inertEicarRejected: await scan(eicar) === 'deny',
    trailingDataRejected: trailingUpload.status === 415
  }
  assert.deepEqual(result, {
    cleanJpegScan: 'clean',
    cleanJpegAccepted: true,
    inertEicarRejected: true,
    trailingDataRejected: true
  })
  console.log(JSON.stringify(result))
})().catch(error => {
  console.error(error)
  process.exitCode = 1
})
