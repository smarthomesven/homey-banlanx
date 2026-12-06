'use strict';

const Homey = require('homey');


module.exports = class MyDriver extends Homey.Driver {

  /**
   * onInit is called when the driver is initialized.
   */
  async onInit() {
    this.log('MyDriver has been initialized');
  }
  async onPair(session) {
    session.setHandler('showView', async (viewId) => {
      if (viewId === 'login') {
        await session.showView('list_devices');
      }
    });

    session.setHandler('login', async (data) => {
      try {
        const email = data.email;
        const password = data.password;
        const { user, tokens } = await this.homey.app._client.login(email,password);
        if (!tokens.token || !tokens.refreshToken) {
          throw new Error('Invalid tokens received from login');
        }
        this.homey.settings.set('user', user);
        this.homey.settings.set('tokens', tokens);
        await session.showView('list_devices');
        return true;
      } catch (error) {
        return false;
      }
    });

    session.setHandler('list_devices', async () => {
      return await this.onPairListDevices();
    });
  }

  /**
   * onPairListDevices is called when a user is adding a device
   * and the 'list_devices' view is called.
   * This should return an array with the data of devices that are available for pairing.
   */
  async onPairListDevices() {
    const devices = await this.homey.app._client.getDeviceList();
    this.log('Devices found:', devices);
    return devices.devices
      .filter(d => d.model === 116)
      .map(d => ({
        name: d.name,
        data: {
          deviceCode: d.deviceCode,
          model: d.model,
        },
        store : {
          mac: d.mac
        }
      }));
  }

};
