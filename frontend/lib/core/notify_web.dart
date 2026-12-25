import 'dart:js_interop';

import 'package:web/web.dart' as web;

/// Ask the browser for permission to show notifications, once. Returns true
/// when they are allowed. A browser that does not support them returns false.
Future<bool> ensureNotifyPermission() async {
  try {
    final current = web.Notification.permission;
    if (current == 'granted') return true;
    if (current == 'denied') return false;
    final result = await web.Notification.requestPermission().toDart;
    return result.toDart == 'granted';
  } catch (_) {
    return false;
  }
}

bool get notifyGranted {
  try {
    return web.Notification.permission == 'granted';
  } catch (_) {
    return false;
  }
}

/// Pop a desktop notification. No-op unless permission was granted.
void showDesktopNotification(String title, String body) {
  try {
    if (web.Notification.permission != 'granted') return;
    web.Notification(title, web.NotificationOptions(body: body));
  } catch (_) {}
}
