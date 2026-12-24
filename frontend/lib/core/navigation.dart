import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

/// Back navigation that never dead-ends: pop when the router has history,
/// otherwise (a deep link or a reload) go to [fallback].
void goBackOr(BuildContext context, String fallback) {
  final router = GoRouter.of(context);
  if (router.canPop()) {
    router.pop();
  } else {
    router.go(fallback);
  }
}

/// The app bar Back arrow shared by every page that has one.
class AppBackButton extends StatelessWidget {
  const AppBackButton({super.key, required this.fallback});

  final String fallback;

  @override
  Widget build(BuildContext context) {
    return IconButton(
      key: const Key('app-back'),
      tooltip: 'Back',
      icon: const Icon(Icons.arrow_back),
      onPressed: () => goBackOr(context, fallback),
    );
  }
}

/// Where a scan row leads: finished scans (done, failed, cancelled) open the
/// findings directly; only queued or running scans open the progress page.
String scanRoute(String id, String status) {
  final active = status == 'queued' || status == 'running';
  final seg = Uri.encodeComponent(id);
  return active ? '/scans/$seg' : '/scans/$seg/findings';
}

/// Every Rescan button's tooltip: a rescan checks the latest code, so it
/// needs the updated zip (VibeScan can't see changes made since the last
/// upload).
const String kRescanTooltip = 'Scan an updated zip of this project';
