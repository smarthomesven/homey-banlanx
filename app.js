'use strict';

const Homey = require('homey');
const { BanlanXClient, protocol, effects } = require('./lib');
const HomeyPush = require('./push/push');


module.exports = class MyApp extends Homey.App {

  /**
   * onInit is called when the app is initialized.
   */
  async onInit() {
    this.log('MyApp has been initialized');
    this._client = new BanlanXClient({ frameVersion: 2 });
    if (this.homey.settings.get('tokens')) {
      this._client.setTokens(this.homey.settings.get('tokens'));
    }
    this.push = new HomeyPush(this);
    await this.push.startPush();
  }

  async onUninit() {
    this.log('MyApp is being uninitialized...');
    this.push.stopPush();
  }

};
