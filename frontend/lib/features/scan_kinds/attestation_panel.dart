/// The ownership confirmation every non-code scan kind shows above its Start
/// button (contract "Frontend contract", R56). The wording comes from the
/// server; the box is never pre-ticked and never remembered.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api_client.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/widgets.dart';

/// The network panel's title (frontend copy).
const String kNetworkAttestTitle = 'Only check devices you own.';

/// What the panel currently says: the R56 `attestation` body plus whether the
/// retyped target matches.
@immutable
class AttestationValue {
  const AttestationValue({
    required this.owned,
    required this.textVersion,
    this.retyped,
    this.retypeMatches = true,
  });

  final bool owned;
  final String textVersion;

  /// The "Type it again" text as typed; null when no retype is asked.
  final String? retyped;

  /// True when [retyped] names the target, or when no retype is asked.
  final bool retypeMatches;

  /// The `attestation` body; a network form passes [confirmedPublic] after
  /// its public-host dialog.
  Map<String, Object?> toJson({bool confirmedPublic = false}) {
    return <String, Object?>{
      'owned': owned,
      'text_version': textVersion,
      'retyped': ?retyped,
      'confirmed_public': confirmedPublic,
    };
  }
}

String _host(String text) {
  final lower = text.toLowerCase();
  return lower.endsWith('.') ? lower.substring(0, lower.length - 1) : lower;
}

/// True when [typed] names [target]: case-insensitive, one trailing dot
/// ignored on either side.
bool sameRetypedHost(String typed, String target) {
  return _host(typed) == _host(target);
}

/// How many characters [after] inserts into [before]: what is left of it
/// once the text both share at the start and at the end is taken away.
int insertedLength(String before, String after) {
  final shortest = math.min(before.length, after.length);
  var start = 0;
  while (start < shortest && before[start] == after[start]) {
    start++;
  }
  var end = 0;
  while (end < shortest - start &&
      before[before.length - 1 - end] == after[after.length - 1 - end]) {
    end++;
  }
  return after.length - start - end;
}

/// Paste is blocked in the retype field: the point is to type it. An edit
/// that inserts more than one character at once (a paste, a drop, an
/// autofill) is refused. It works on the web too, where the browser pastes
/// without a key event a shortcut could stop.
class TypedOnlyFormatter extends TextInputFormatter {
  const TypedOnlyFormatter();

  @override
  TextEditingValue formatEditUpdate(
    TextEditingValue oldValue,
    TextEditingValue newValue,
  ) {
    final inserted = insertedLength(oldValue.text, newValue.text);
    return inserted > 1 ? oldValue : newValue;
  }
}

/// Turns the browser's own context menu (and its Paste item) off while the
/// retype field has focus, and back on when it loses it. Only the web has
/// one; tests replace it to see the calls.
@visibleForTesting
ValueChanged<bool> setBrowserMenu = _setBrowserMenu;

void _setBrowserMenu(bool enabled) {
  if (!kIsWeb) return;
  if (enabled) {
    unawaited(BrowserContextMenu.enableContextMenu());
  } else {
    unawaited(BrowserContextMenu.disableContextMenu());
  }
}

Widget _noMenu(BuildContext context, EditableTextState state) {
  return const SizedBox.shrink();
}

class AttestationPanel extends ConsumerStatefulWidget {
  const AttestationPanel({
    super.key,
    required this.kind,
    this.retypeTarget,
    required this.onChanged,
  });

  /// `network` or `email`: whose wording `GET /api/attestations/{kind}` gives.
  final String kind;

  /// The host to type again (network); null shows no retype field.
  final String? retypeTarget;
  final ValueChanged<AttestationValue> onChanged;

  @override
  ConsumerState<AttestationPanel> createState() => _AttestationPanelState();
}

class _AttestationPanelState extends ConsumerState<AttestationPanel> {
  final TextEditingController _retype = TextEditingController();
  final FocusNode _retypeFocus = FocusNode(debugLabel: 'attest-retype');
  late Future<AttestationText> _text = _load();
  String? _version;
  bool _owned = false;

  /// Counts the loads; only the newest one may set [_version].
  int _generation = 0;

  /// True while this panel has the browser's context menu turned off.
  bool _menuOff = false;

  @override
  void initState() {
    super.initState();
    _retypeFocus.addListener(_syncBrowserMenu);
  }

  @override
  void didUpdateWidget(AttestationPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.kind != widget.kind) {
      // The retype field unmounts while the new wording loads.
      _releaseRetypeFocus();
      _owned = false;
      _version = null;
      _retype.clear();
      _text = _load();
      _reportAfterFrame();
    } else if (oldWidget.retypeTarget != widget.retypeTarget) {
      if (widget.retypeTarget == null) _releaseRetypeFocus();
      _reportAfterFrame();
    }
  }

  /// Takes focus off the retype field before it unmounts and turns the
  /// browser menu back on at once: the focus listener is not told when a
  /// focused field unmounts.
  void _releaseRetypeFocus() {
    _retypeFocus.unfocus();
    if (_menuOff) {
      _menuOff = false;
      setBrowserMenu(true);
    }
  }

  /// Reports what the panel says now (after a kind change: unticked) once
  /// this frame is built. The parent is building when [didUpdateWidget]
  /// runs, so a setState in its [AttestationPanel.onChanged] would assert.
  void _reportAfterFrame() {
    final generation = _generation;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || generation != _generation) return;
      widget.onChanged(_value(_version ?? ''));
    });
  }

  @override
  void dispose() {
    _retypeFocus.removeListener(_syncBrowserMenu);
    if (_menuOff) setBrowserMenu(true);
    _retypeFocus.dispose();
    _retype.dispose();
    super.dispose();
  }

  void _syncBrowserMenu() {
    final off = _retypeFocus.hasFocus;
    if (off == _menuOff) return;
    _menuOff = off;
    setBrowserMenu(!off);
  }

  Future<AttestationText> _load() async {
    final generation = ++_generation;
    final api = ref.read(apiClientProvider);
    final text = await api.attestationText(widget.kind);
    // A later load (another kind, or a retry) owns the version now.
    if (generation == _generation) _version = text.textVersion;
    return text;
  }

  void _retry() {
    _releaseRetypeFocus();
    setState(() {
      _owned = false;
      _version = null;
      _text = _load();
    });
  }

  void _setOwned(bool? value) {
    setState(() => _owned = value ?? false);
    _report();
  }

  void _report() {
    final version = _version;
    if (version == null) return;
    widget.onChanged(_value(version));
  }

  AttestationValue _value(String version) {
    final target = widget.retypeTarget;
    return AttestationValue(
      owned: _owned,
      textVersion: version,
      retyped: target == null ? null : _retype.text,
      retypeMatches: target == null || sameRetypedHost(_retype.text, target),
    );
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<AttestationText>(
      future: _text,
      builder: (context, snapshot) {
        final text = snapshot.data;
        if (snapshot.hasError) {
          return ErrorCard(
            title: 'Could not load the ownership statement',
            error: snapshot.error!,
            onRetry: _retry,
          );
        }
        final loading = snapshot.connectionState != ConnectionState.done;
        if (text == null || loading) return const LinearProgressIndicator();
        return _panel(text);
      },
    );
  }

  Widget _panel(AttestationText text) {
    final theme = Theme.of(context);
    final title = widget.kind == 'network' ? kNetworkAttestTitle : null;
    final explanation = text.explanation;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (title != null) Text(title, style: theme.textTheme.titleMedium),
        if (explanation != null) ...[
          const SizedBox(height: 8),
          Text(escapeControlChars(explanation, keepWhitespace: true)),
        ],
        CheckboxListTile(
          key: const Key('attest-owned'),
          contentPadding: EdgeInsets.zero,
          controlAffinity: ListTileControlAffinity.leading,
          value: _owned,
          title: Text(escapeControlChars(text.statement)),
          onChanged: _setOwned,
        ),
        if (widget.retypeTarget != null)
          TextField(
            key: const Key('attest-retype'),
            controller: _retype,
            focusNode: _retypeFocus,
            autocorrect: false,
            enableSuggestions: false,
            inputFormatters: const [TypedOnlyFormatter()],
            decoration: const InputDecoration(labelText: 'Type it again'),
            contextMenuBuilder: _noMenu,
            onChanged: (_) => _report(),
          ),
      ],
    );
  }
}
