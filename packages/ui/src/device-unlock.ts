export interface DeviceUnlockStatus {
  available: boolean;
  enabled: boolean;
  label: string;
}
export interface DeviceUnlock {
  status(): Promise<DeviceUnlockStatus>;
  save(value: string): Promise<void>;
  read(): Promise<string>;
  remove(): Promise<void>;
}
let adapter: DeviceUnlock | undefined;
export const getDeviceUnlock = () => adapter;
export function configureDeviceUnlock(value: DeviceUnlock): void {
  adapter = value;
}
