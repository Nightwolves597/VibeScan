/// In-memory stand-in for the browser's localStorage (tests, non-web).
final Map<String, String> _memory = <String, String>{};

String? readLocal(String key) => _memory[key];

void writeLocal(String key, String value) => _memory[key] = value;
