/// The Network checks card of Settings (M5, replaces the foundation stub):
/// the `settings-network` switch, the VIBESCAN_NETWORK_OFF note, the allowed
/// servers list with its add dialog, the limits per scope and whether legacy
/// TLS can be tested on this computer. The constructor is the foundation's
/// (R80). The card reads `GET /api/network/policy` itself; while that call
/// loads or fails, the switch still works from the card's own fields (R90).
library;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/providers.dart';
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart' show ErrorCard;
import 'network_api.dart';
import 'network_models.dart';
import 'network_providers.dart';

/// The `settings-network` switch subtitle (contract "Settings").
const String kNetworkSwitchSubtitle =
    'Lets a network check connect to a device you own, after you confirm it '
    'is yours. Code scans never connect anywhere. On by default.';

/// The switch subtitle while `VIBESCAN_NETWORK_OFF` is set.
const String kNetworkHardOffText =
    'Turned off on this computer by VIBESCAN_NETWORK_OFF';

/// The line under the "Allowed servers" heading.
const String kAllowedServersLine =
    'Public servers you own. A network check of an internet address only '
    'runs for servers on this list.';

/// The add dialog's ownership checkbox.
const String kAllowedServerConfirm =
    'I own this server, or I have written permission to test it';

const Size _kMinTarget = Size(VsShapes.minTarget, VsShapes.minTarget);

/// The route visits whose `?add_server=` already opened the dialog, so a
/// rebuilt card does not open it again for the same navigation.
final Expando<bool> _addServerOpened = Expando<bool>('add_server');

/// "This computer and local network: 8 at a time, up to 400 connections ·
/// Internet: 4 at a time, up to 250 connections", from the policy's caps;
/// null when the policy carries neither scope.
String? networkLimitsLine(Map<String, NetworkCaps> caps) {
  String part(String label, NetworkCaps c) {
    return '$label: ${c.concurrency} at a time, up to ${c.connections} '
        'connections';
  }

  final local = caps['loopback'] ?? caps['private'];
  final internet = caps['public'];
  final parts = [
    if (local != null) part('This computer and local network', local),
    if (internet != null) part('Internet', internet),
  ];
  return parts.isEmpty ? null : parts.join(' · ');
}

/// "Legacy TLS testing on this computer: available", "not available" or
/// "unknown", for `local_tls.legacy_versions` true, false or null.
String legacyTlsLine(bool? legacyTls) {
  final state = switch (legacyTls) {
    true => 'available',
    false => 'not available',
    null => 'unknown',
  };
  return 'Legacy TLS testing on this computer: $state';
}

/// What a failed call shows: the escaped message and hint of an API error.
String _failureText(Object error, String fallback) {
  if (error is ApiException) return escapeControlChars(error.display);
  return fallback;
}

/// Opens the "Add a server" dialog, pre-filled with [initialHost]. **Add**
/// sends `POST /api/network/allowlist` `{"host", "confirm": true}`. A refusal
/// keeps the dialog open with the server's message and hint; a success
/// closes it and reloads the policy.
Future<void> showAddAllowedServerDialog(
  BuildContext context,
  WidgetRef ref, {
  String initialHost = '',
}) async {
  final api = ref.read(apiClientProvider);
  final container = ProviderScope.containerOf(context, listen: false);
  Future<void> add(String host) async {
    await api.addAllowedServer(host);
    container.invalidate(networkPolicyProvider);
  }

  await showVsDialog<bool>(
    context,
    builder: (_) => _AddServerDialog(initialHost: initialHost, add: add),
  );
}

class NetworkSettingsCard extends ConsumerStatefulWidget {
  const NetworkSettingsCard({
    super.key,
    required this.enabled,
    required this.busy,
    required this.onChanged,
  });

  /// The stored `network_enabled` setting.
  final bool enabled;

  /// True while a settings PATCH is in flight: the switch is disabled.
  final bool busy;
  final ValueChanged<bool> onChanged;

  @override
  ConsumerState<NetworkSettingsCard> createState() =>
      _NetworkSettingsCardState();
}

class _NetworkSettingsCardState extends ConsumerState<NetworkSettingsCard> {
  /// Hosts whose remove call is in flight.
  final Set<String> _removing = <String>{};

  @override
  void initState() {
    super.initState();
    // `/settings?add_server=<host>` (the network form's "Add to allowed
    // servers") opens the dialog once, after the first frame.
    WidgetsBinding.instance.addPostFrameCallback((_) => _openFromRoute());
  }

  void _openFromRoute() {
    if (!mounted) return;
    final router = GoRouter.maybeOf(context);
    if (router == null) return;
    final visit = router.routerDelegate.currentConfiguration;
    final host = visit.uri.queryParameters['add_server'];
    if (host == null || _addServerOpened[visit] != null) return;
    _addServerOpened[visit] = true;
    showAddAllowedServerDialog(context, ref, initialHost: host);
  }

  Future<void> _remove(String host) async {
    if (_removing.contains(host)) return;
    final api = ref.read(apiClientProvider);
    final container = ProviderScope.containerOf(context, listen: false);
    final messenger = ScaffoldMessenger.maybeOf(context);
    setState(() => _removing.add(host));
    try {
      await api.removeAllowedServer(host);
      container.invalidate(networkPolicyProvider);
    } catch (e) {
      final text = _failureText(e, 'Could not remove the server. Try again.');
      messenger?.showSnackBar(SnackBar(content: Text(text)));
    } finally {
      if (mounted) setState(() => _removing.remove(host));
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final small = theme.textTheme.bodySmall;
    final policy = ref.watch(networkPolicyProvider);
    final data = policy.hasError ? null : policy.value;
    final error = policy.error;
    final hardOff = data?.hardOff ?? false;
    return Card(
      key: const Key('settings-network-card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Network checks', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('settings-network'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Allow network checks'),
              subtitle: Text(
                hardOff ? kNetworkHardOffText : kNetworkSwitchSubtitle,
              ),
              value: widget.enabled && !hardOff,
              onChanged: widget.busy || hardOff ? null : widget.onChanged,
            ),
            const SizedBox(height: 8),
            Text('Allowed servers', style: theme.textTheme.labelLarge),
            const SizedBox(height: 4),
            Text(kAllowedServersLine, style: small),
            if (data != null) ..._details(data, small),
            if (data == null && error != null) ...[
              const SizedBox(height: 8),
              ErrorCard(
                key: const Key('network-policy-error'),
                title: 'Could not load the network settings',
                error: error,
                onRetry: () => ref.invalidate(networkPolicyProvider),
              ),
            ],
          ],
        ),
      ),
    );
  }

  List<Widget> _details(NetworkPolicy policy, TextStyle? small) {
    final limits = networkLimitsLine(policy.caps);
    return [
      for (final host in policy.allowlist)
        Row(
          key: Key('allowlist-row-$host'),
          children: [
            Expanded(child: Text(escapeControlChars(host))),
            IconButton(
              key: Key('allowlist-remove-$host'),
              tooltip: 'Remove ${escapeControlChars(host)}',
              icon: const Icon(Icons.remove_circle_outline),
              onPressed: _removing.contains(host) ? null : () => _remove(host),
            ),
          ],
        ),
      Align(
        alignment: Alignment.centerLeft,
        child: TextButton.icon(
          key: const Key('allowlist-add'),
          style: TextButton.styleFrom(minimumSize: _kMinTarget),
          onPressed: () => showAddAllowedServerDialog(context, ref),
          icon: const Icon(Icons.add),
          label: const Text('Add a server'),
        ),
      ),
      if (limits != null)
        Text(limits, key: const Key('network-limits'), style: small),
      Text(
        legacyTlsLine(policy.legacyTls),
        key: const Key('network-legacy-tls'),
        style: small,
      ),
    ];
  }
}

class _AddServerDialog extends StatefulWidget {
  const _AddServerDialog({required this.initialHost, required this.add});

  final String initialHost;
  final Future<void> Function(String host) add;

  @override
  State<_AddServerDialog> createState() => _AddServerDialogState();
}

class _AddServerDialogState extends State<_AddServerDialog> {
  late final TextEditingController _controller;
  bool _confirmed = false;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialHost);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  bool get _canAdd {
    return !_busy && _confirmed && _controller.text.trim().isNotEmpty;
  }

  Future<void> _submit() async {
    if (!_canAdd) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    String? failure;
    try {
      await widget.add(_controller.text.trim());
    } catch (e) {
      failure = _failureText(e, 'Could not add the server. Try again.');
    }
    if (!mounted) return;
    if (failure != null) {
      setState(() {
        _busy = false;
        _error = failure;
      });
      return;
    }
    Navigator.of(context).pop(true);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final error = _error;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('Add a server', style: VsText.heading.copyWith(color: c.label)),
          const SizedBox(height: 8),
          Text(
            kAllowedServersLine,
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('allowlist-host'),
            controller: _controller,
            autofocus: true,
            enabled: !_busy,
            decoration: const InputDecoration(
              labelText: 'Server name or IP, e.g. vps.example.net',
            ),
            onChanged: (_) => setState(() => _error = null),
            onSubmitted: (_) => _submit(),
          ),
          const SizedBox(height: 8),
          // Its own Material: the glass surface's DecoratedBox would hide
          // the tile's ink otherwise.
          Material(
            type: MaterialType.transparency,
            child: CheckboxListTile(
              key: const Key('allowlist-confirm'),
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              title: const Text(kAllowedServerConfirm),
              value: _confirmed,
              onChanged: _busy
                  ? null
                  : (v) => setState(() => _confirmed = v ?? false),
            ),
          ),
          if (error != null) ...[
            const SizedBox(height: 8),
            Text(
              error,
              key: const Key('allowlist-error'),
              style: VsText.secondary.copyWith(color: c.criticalText),
            ),
          ],
          const SizedBox(height: 12),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 8,
            children: [
              TextButton(
                key: const Key('allowlist-cancel'),
                style: TextButton.styleFrom(minimumSize: _kMinTarget),
                onPressed: () => Navigator.of(context).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                key: const Key('allowlist-submit'),
                style: FilledButton.styleFrom(minimumSize: _kMinTarget),
                onPressed: _canAdd ? _submit : null,
                child: const Text('Add'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
