/**
 * banlanx-cloud
 *
 * Unofficial Node.js library for the BanlanX (LED Hue / SP LED) cloud —
 * app.ledhue.com — used by the BanlanX Android/iOS app to control
 * SPxxxE LED strip controllers over the internet (cloud relay), without
 * Bluetooth or LAN access.
 *
 * Main entry point: BanlanXClient
 *
 * Typical use:
 *
 *   const { BanlanXClient } = require('banlanx-cloud');
 *   const banlanx = new BanlanXClient();
 *   await banlanx.login('you@example.com', 'secret');
 *   await banlanx.setPower('DEVICE_CODE', true);
 *   await banlanx.setEffect('DEVICE_CODE', 96);           // effect 1-146
 *   await banlanx.setSolidColor('DEVICE_CODE', 255, 80, 0);
 *   await banlanx.setBrightness('DEVICE_CODE', 128);
 *
 * See README.md for the full API and the reverse-engineering notes.
 */

'use strict';

module.exports = {
  BanlanXClient: require('./client').BanlanXClient,
  BanlanXError: require('./client').BanlanXError,
  spOpenSignature: require('./client').spOpenSignature,
  banlanxPasswordHash: require('./client').banlanxPasswordHash,
  protocol: require('./protocol'),
  effects: require('./effects'),
};
