import 'package:web/web.dart' as web;

/// Small per-device preferences in localStorage (the desktop app keeps it between runs).
String? readLocal(String key) {
  try {
    return web.window.localStorage.getItem(key);
  } catch (_) {
    return null;
  }
}

void writeLocal(String key, String value) {
  try {
    web.window.localStorage.setItem(key, value);
  } catch (_) {
    // Storage can be off (private windows); the preference just isn't kept.
  }
}
