import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_web_plugins/url_strategy.dart';
import 'package:web/web.dart' as web;

import 'app.dart';

void main() {
  // Clean URLs (/scans/abc) instead of /#/scans/abc; the backend serves
  // index.html as the SPA fallback for every non-/api path.
  usePathUrlStrategy();
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ProviderScope(child: VibeScanApp()));
  // Remove the HTML splash from index.html once the first Flutter frame is up.
  WidgetsBinding.instance.addPostFrameCallback((_) {
    web.document.getElementById('splash')?.remove();
  });
}
