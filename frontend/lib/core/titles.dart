import 'models.dart';

/// Plain-language titles by Bandit rule id (plan-chosen copy).
const Map<String, String> kPlainTitles = <String, String>{
  'B101': 'Security check done with assert',
  'B102': 'Code run with exec()',
  'B103': 'File permissions set too wide',
  'B104': 'Server listens on every network address',
  'B105': 'Password written in the code',
  'B106': 'Password passed as a fixed argument',
  'B107': 'Password used as a default value',
  'B108': 'Temporary file in a shared, guessable place',
  'B110': 'Error silently ignored',
  'B112': 'Error silently skipped in a loop',
  'B113': 'Web request without a timeout',
  'B201': 'Flask debug mode left on',
  'B202': 'Archive unpacked without checking paths',
  'B301': 'Loading pickle data (can run code)',
  'B302': 'Loading marshal data (can run code)',
  'B303': 'Weak hash (MD5 or SHA-1)',
  'B304': 'Weak cipher',
  'B305': 'Weak cipher mode',
  'B307': 'Code run with eval()',
  'B310': 'URL opened without checking its scheme',
  'B311': 'Guessable random numbers',
  'B312': 'Unencrypted Telnet connection',
  'B313': 'XML parsed unsafely',
  'B314': 'XML parsed unsafely',
  'B315': 'XML parsed unsafely',
  'B316': 'XML parsed unsafely',
  'B317': 'XML parsed unsafely',
  'B318': 'XML parsed unsafely',
  'B319': 'XML parsed unsafely',
  'B320': 'XML parsed unsafely',
  'B321': 'Unencrypted FTP connection',
  'B323': 'Certificate checks turned off',
  'B324': 'Weak hash (MD5 or SHA-1)',
  'B401': 'Telnet module imported',
  'B402': 'FTP module imported',
  'B403': 'Pickle module imported',
  'B405': 'Unsafe XML library imported',
  'B406': 'Unsafe XML library imported',
  'B407': 'Unsafe XML library imported',
  'B408': 'Unsafe XML library imported',
  'B409': 'Unsafe XML library imported',
  'B410': 'Unsafe XML library imported',
  'B411': 'Unsafe XML library imported',
  'B501': 'Web request with certificate checks off',
  'B502': 'Old, broken SSL/TLS version',
  'B503': 'Old SSL/TLS versions allowed',
  'B504': 'SSL/TLS without a version',
  'B505': 'Encryption key too short',
  'B506': 'YAML loaded unsafely (can run code)',
  'B507': 'SSH host key not checked',
  'B601': 'Shell command through Paramiko',
  'B602': 'Shell command run with shell=True',
  'B603': 'Program started — check where its input comes from',
  'B604': 'Function called with shell=True',
  'B605': 'Shell command started from a string',
  'B606': 'Program started without a shell',
  'B607': 'Program started by a partial path',
  'B608': 'Database query built from text (SQL injection)',
  'B609': 'Wildcard in a shell command',
  'B610': 'Raw SQL in Django extra()',
  'B611': 'Raw SQL in Django RawSQL',
  'B701': 'Jinja2 templates without auto-escaping',
  'B702': 'Mako templates without escaping',
  'B703': 'HTML marked safe in Django',
  'B704': 'HTML marked safe with markupsafe',
};

/// The plain title for [f]: the table entry for its rule id, else the
/// backend's own title with control characters escaped.
String plainTitle(Finding f) {
  return kPlainTitles[f.ruleId] ?? escapeControlChars(f.title);
}

/// Display label per detector (`source_tool`); other tools show their name.
const Map<String, String> kDetectorLabels = <String, String>{
  'analyzer': 'VibeScan route checks',
};

/// The label of detector [tool]: the table entry, else the tool name with
/// control characters escaped.
String detectorLabel(String tool) {
  return kDetectorLabels[tool] ?? escapeControlChars(tool);
}
