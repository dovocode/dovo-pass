chrome.action.onClicked.addListener((tab) => {
  void chrome.tabs.create({ url: chrome.runtime.getURL(`index.html?target=${tab.id ?? ''}`) });
});
import './passkey-worker';
