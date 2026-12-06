'use strict';

const Homey = require('homey');

module.exports = class MyDevice extends Homey.Device {

  /**
   * onInit is called when the device is initialized.
   */
  async onInit() {
    this.log('MyDevice has been initialized');
    await this.pollStatus();
    this.homey.setInterval(async () => {
      await this.pollStatus();
    }, 600000);
    this.registerCapabilityListener('onoff', async (value) => {
      await this.homey.app._client.setPower(this.getData().deviceCode, value, { model: this.getData().model });
      return true;
    });
    this.registerCapabilityListener('dim', async (value) => {
      await this.homey.app._client.setBrightness(this.getData().deviceCode, value * 255, { model: this.getData().model });
      return true;
    });
    // light saturation and hue
    this.registerMultipleCapabilityListener(['light_hue', 'light_saturation'], async (values) => {
      const hue = values.light_hue ?? this.getCapabilityValue('light_hue');
      const saturation = values.light_saturation ?? this.getCapabilityValue('light_saturation');
      const [r, g, b] = this.hsvToRgb(hue, saturation, 1);
      await this.homey.app._client.setSolidColor(this.getData().deviceCode, r, g, b, { model: this.getData().model });
    }, 300);
  }

  hsvToRgb(h, s, v) {
    const i = Math.floor(h * 6) % 6;
    const f = h * 6 - Math.floor(h * 6);
    const p = v * (1 - s);
    const q = v * (1 - f * s);
    const t = v * (1 - (1 - f) * s);
    const [r, g, b] = [
      [v, t, p],
      [q, v, p],
      [p, v, t],
      [p, q, v],
      [t, p, v],
      [v, p, q],
    ][i];
    return [r * 255, g * 255, b * 255];
  }

  rgbToHsv(r, g, b) {
    r /= 255;
    g /= 255;
    b /= 255;

    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const delta = max - min;
    let hue = 0;

    if (delta !== 0) {
      if (max === r) {
        hue = ((g - b) / delta) % 6;
      } else if (max === g) {
        hue = (b - r) / delta + 2;
      } else {
        hue = (r - g) / delta + 4;
      }
      hue /= 6;
      if (hue < 0) hue += 1;
    }

    const saturation = max === 0 ? 0 : delta / max;
    return [hue, saturation];
  }

  async pollStatus() {
    const state = await this.homey.app._client.getState(this.getData().deviceCode, { model: this.getData().model });
    this.log('Device state:', state);
    //this.setCapabilityValue('onoff', state.status.power);
    //this.setCapabilityValue('dim', state.status.brightness / 255);
    if (state.status.mode === 1) {
      const [hue, saturation] = this.rgbToHsv(...state.status.rgb);
      this.setCapabilityValue('light_hue', hue);
      this.setCapabilityValue('light_saturation', saturation);
    }
  }

  /**
   * onAdded is called when the user adds the device, called just after pairing.
   */
  async onAdded() {
    this.log('MyDevice has been added');
  }

  /**
   * onSettings is called when the user updates the device's settings.
   * @param {object} event the onSettings event data
   * @param {object} event.oldSettings The old settings object
   * @param {object} event.newSettings The new settings object
   * @param {string[]} event.changedKeys An array of keys changed since the previous version
   * @returns {Promise<string|void>} return a custom message that will be displayed
   */
  async onSettings({ oldSettings, newSettings, changedKeys }) {
    this.log('MyDevice settings where changed');
  }

  /**
   * onRenamed is called when the user updates the device's name.
   * This method can be used this to synchronise the name to the device.
   * @param {string} name The new name
   */
  async onRenamed(name) {
    this.log('MyDevice was renamed');
  }

  /**
   * onDeleted is called when the user deleted the device.
   */
  async onDeleted() {
    this.log('MyDevice has been deleted');
  }

};
