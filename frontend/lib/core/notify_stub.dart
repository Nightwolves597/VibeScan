/// VM and test builds: no desktop notifications.
Future<bool> ensureNotifyPermission() async => false;

bool get notifyGranted => false;

void showDesktopNotification(String title, String body) {}
