import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:re_highlight/languages/bash.dart';
import 'package:re_highlight/languages/dart.dart';
import 'package:re_highlight/languages/go.dart';
import 'package:re_highlight/languages/java.dart';
import 'package:re_highlight/languages/javascript.dart';
import 'package:re_highlight/languages/json.dart';
import 'package:re_highlight/languages/php.dart';
import 'package:re_highlight/languages/plaintext.dart';
import 'package:re_highlight/languages/python.dart';
import 'package:re_highlight/languages/ruby.dart';
import 'package:re_highlight/languages/sql.dart';
import 'package:re_highlight/languages/typescript.dart';
import 'package:re_highlight/languages/xml.dart';
import 'package:re_highlight/languages/yaml.dart';
import 'package:re_highlight/re_highlight.dart';
import 'package:re_highlight/styles/atom-one-dark.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/models.dart';
import '../../core/remediation.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

typedef LinkLauncher = Future<bool> Function(Uri uri);

Future<bool> _launchExternal(Uri uri) {
  return launchUrl(uri, mode: LaunchMode.externalApplication);
}

/// Extension to re_highlight language id (the ids registered below).
String highlightLanguageFor(String? file) {
  if (file == null) return 'plaintext';
  final name = file.toLowerCase();
  final dot = name.lastIndexOf('.');
  if (dot < 0) return 'plaintext';
  return switch (name.substring(dot)) {
    '.py' => 'python',
    '.js' || '.mjs' || '.cjs' || '.jsx' => 'javascript',
    '.ts' || '.tsx' => 'typescript',
    '.php' => 'php',
    '.rb' => 'ruby',
    '.go' => 'go',
    '.java' || '.kt' => 'java',
    '.dart' => 'dart',
    '.yml' || '.yaml' => 'yaml',
    '.json' => 'json',
    '.html' || '.htm' || '.xml' || '.svg' => 'xml',
    '.sh' || '.bash' || '.env' => 'bash',
    '.sql' => 'sql',
    _ => 'plaintext',
  };
}

/// `read_context` returns lines line_start-10 .. line_end+10 clipped at 1.
int contextFirstLine(Finding f) {
  final start = f.lineStart;
  if (start == null) return 1;
  return math.max(1, start - 10);
}

final Highlight _highlight = _buildHighlight();

Highlight _buildHighlight() {
  final highlight = Highlight();
  highlight.registerLanguages(<String, Mode>{
    'python': langPython,
    'javascript': langJavascript,
    'typescript': langTypescript,
    'php': langPhp,
    'ruby': langRuby,
    'go': langGo,
    'java': langJava,
    'dart': langDart,
    'yaml': langYaml,
    'json': langJson,
    'xml': langXml,
    'bash': langBash,
    'sql': langSql,
    'plaintext': langPlaintext,
  });
  return highlight;
}

/// One line to a coloured TextSpan. Lines are highlighted independently, which
/// is good enough for a 20-line context window and keeps per-line backgrounds.
/// Control, bidi and zero-width characters are escaped first: code comes from
/// uploaded archives and must never reorder what the reader sees.
TextSpan highlightLine(String line, String language, TextStyle base) {
  final safe = escapeControlChars(line.replaceAll('\t', '    '));
  if (safe.isEmpty) return TextSpan(text: ' ', style: base);
  try {
    final result = _highlight.highlight(
      code: safe,
      language: language,
      ignoreIllegals: true,
    );
    final renderer = TextSpanRenderer(base, atomOneDarkTheme);
    result.render(renderer);
    final span = renderer.span;
    if (span == null) return TextSpan(text: safe, style: base);
    return TextSpan(style: base, children: [span]);
  } on Object {
    return TextSpan(text: safe, style: base);
  }
}

/// Numbered code lines; lines `highlightStart..highlightEnd` carry a 3 px
/// `tint` left border and a 12 % `tint` wash over the code background.
class CodeView extends StatelessWidget {
  const CodeView({
    super.key,
    required this.lines,
    required this.firstLine,
    required this.language,
    this.highlightStart,
    this.highlightEnd,
  });

  final List<String> lines;
  final int firstLine;
  final String language;
  final int? highlightStart;
  final int? highlightEnd;

  bool _isHit(int lineNo) {
    final s = highlightStart;
    if (s == null) return false;
    final e = highlightEnd ?? s;
    return lineNo >= s && lineNo <= e;
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final digits = '${firstLine + lines.length}'.length;
    final gutterWidth = digits * 9.0 + 16;
    final base = kCodeStyle.copyWith(color: c.codeText);
    final gutterStyle = kCodeStyle.copyWith(
      color: c.codeText.withValues(alpha: 0.55),
    );
    final wash = Color.alphaBlend(
      c.tint.withValues(alpha: 0.12),
      c.codeBackground,
    );
    return Container(
      decoration: BoxDecoration(
        color: c.codeBackground,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: IntrinsicWidth(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (var i = 0; i < lines.length; i++)
                _line(i, base, gutterStyle, gutterWidth, wash, c.tint),
            ],
          ),
        ),
      ),
    );
  }

  Widget _line(
    int i,
    TextStyle base,
    TextStyle gutterStyle,
    double gutterWidth,
    Color wash,
    Color edge,
  ) {
    final lineNo = firstLine + i;
    final hit = _isHit(lineNo);
    return Container(
      key: Key('code-line-$lineNo'),
      decoration: hit
          ? BoxDecoration(
              color: wash,
              border: Border(left: BorderSide(color: edge, width: 3)),
            )
          : null,
      padding: EdgeInsets.fromLTRB(hit ? 0 : 3, 1, 0, 1),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: gutterWidth,
            child: Text(
              '$lineNo',
              textAlign: TextAlign.right,
              style: gutterStyle,
            ),
          ),
          const SizedBox(width: 12),
          Text.rich(highlightLine(lines[i], language, base), softWrap: false),
          const SizedBox(width: 16),
        ],
      ),
    );
  }
}

/// Key/value table of `Finding.evidence` (tool, test_id, more_info, ...).
/// Keys and values come from scanner output, so both are escaped.
class EvidenceTable extends StatelessWidget {
  const EvidenceTable({super.key, required this.evidence});

  final Map<String, Object?> evidence;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    if (evidence.isEmpty) {
      return Text('No evidence recorded.', style: theme.textTheme.bodySmall);
    }
    final keys = evidence.keys.toList()..sort();
    final line = BorderSide(color: theme.colorScheme.outlineVariant);
    final rowDecoration = BoxDecoration(border: Border(bottom: line));
    final valueStyle = kCodeStyle.copyWith(fontSize: 12);
    return Table(
      columnWidths: const {0: IntrinsicColumnWidth(), 1: FlexColumnWidth()},
      defaultVerticalAlignment: TableCellVerticalAlignment.top,
      children: [
        for (final k in keys)
          TableRow(
            decoration: rowDecoration,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(0, 6, 16, 6),
                child: Text(
                  escapeControlChars(k),
                  style: theme.textTheme.labelLarge,
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 6),
                child: SelectableText(
                  escapeControlChars('${evidence[k]}', keepWhitespace: true),
                  style: valueStyle,
                ),
              ),
            ],
          ),
      ],
    );
  }
}

/// Opens [href] in the browser after the reader confirms the real target.
/// Only absolute http(s) links with a host are ever launched.
Future<void> openExternalLink(
  BuildContext context,
  String? href, {
  LinkLauncher? launcher,
}) async {
  final messenger = ScaffoldMessenger.of(context);
  final uri = safeExternalUri(href);
  if (uri == null) {
    final shown = escapeControlChars(href ?? '');
    messenger.showSnackBar(
      SnackBar(content: Text('Blocked a non-http link: $shown')),
    );
    return;
  }
  final confirmed = await _confirmOpen(context, (href ?? '').trim());
  if (confirmed != true) return;
  final ok = await (launcher ?? _launchExternal)(uri);
  if (!ok) {
    final shown = escapeControlChars('$uri');
    messenger.showSnackBar(SnackBar(content: Text('Could not open $shown')));
  }
}

/// Link text can differ from its target, so show the real href first. The
/// dialog floats on glass ([showVsDialog]).
Future<bool?> _confirmOpen(BuildContext context, String href) {
  final shown = escapeControlChars(href);
  return showVsDialog<bool>(
    context,
    builder: (dialogContext) {
      final c = VsColors.of(dialogContext);
      return ConstrainedBox(
        key: const Key('link-confirm-dialog'),
        constraints: const BoxConstraints(maxWidth: 480),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Open external link?',
                style: VsText.heading.copyWith(color: c.label),
              ),
              const SizedBox(height: 12),
              Flexible(
                child: SingleChildScrollView(
                  child: SelectableText(shown, style: kCodeStyle),
                ),
              ),
              const SizedBox(height: 20),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: [
                  TextButton(
                    onPressed: () => Navigator.of(dialogContext).pop(false),
                    child: const Text('Cancel'),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    onPressed: () => Navigator.of(dialogContext).pop(true),
                    child: const Text('Open'),
                  ),
                ],
              ),
            ],
          ),
        ),
      );
    },
  );
}
