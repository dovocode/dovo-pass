const { getDefaultConfig } = require('expo/metro-config');
const path = require('node:path');
const config = getDefaultConfig(__dirname);
config.watchFolders = [path.resolve(__dirname, '../..')];
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (moduleName.endsWith('/sodium') || moduleName === './sodium') {
    return { type: 'sourceFile', filePath: path.resolve(__dirname, 'src/sodium.native.ts') };
  }
  return context.resolveRequest(context, moduleName, platform);
};
module.exports = config;
