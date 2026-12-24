import 'package:flutter/foundation.dart' show immutable;

/// A plain-language write-up of one rule family: what it is, how to spot it in
/// code and how to avoid it. Copy rules: 1-2 sentences per field, at most 240
/// characters, second person, no standard ids, `avoid` is a concrete change.
@immutable
class PatternExplainer {
  const PatternExplainer({
    required this.what,
    required this.spot,
    required this.avoid,
  });

  final String what;
  final String spot;
  final String avoid;
}

/// One entry for every family in `kRuleFamilies`.
const Map<String, PatternExplainer> kExplainers = <String, PatternExplainer>{
  'sql_injection': PatternExplainer(
    what:
        'Your code builds a database query by gluing text together, so a '
        'visitor can slip their own SQL into it.',
    spot:
        'Look for f-strings, + or % inside execute(), raw() or extra() calls.',
    avoid:
        'Pass values as query parameters (cursor.execute(sql, params)) or '
        "use the ORM's filters instead of building the string.",
  ),
  'shell_injection': PatternExplainer(
    what:
        'Your code starts a command through the shell with text that may '
        'come from a visitor, so they can add commands of their own.',
    spot:
        'Look for shell=True, os.system(), os.popen() or subprocess calls '
        'whose command is an f-string or a joined string.',
    avoid:
        'Pass the command as a list (subprocess.run(["ls", name])) without '
        'shell=True, and never put raw input inside the command.',
  ),
  'code_eval': PatternExplainer(
    what:
        'Your code runs text as if it were Python, so anyone who controls '
        'that text controls your program.',
    spot: 'Look for eval(), exec() and compile() calls with a variable inside.',
    avoid:
        'Parse the data instead: use ast.literal_eval() for simple values or '
        'json.loads() for JSON, and map choices to functions with a dict.',
  ),
  'unsafe_deserialization': PatternExplainer(
    what:
        'Your code loads data with a format that can run code while it '
        'loads, so a crafted file can take over your program.',
    spot: 'Look for pickle.load(s), marshal.load(s), shelve and yaml.load().',
    avoid:
        'Use json for data you receive, or yaml.safe_load() for YAML. Only '
        'unpickle files that your own program wrote and nobody else can edit.',
  ),
  'xml_parsing': PatternExplainer(
    what:
        'The XML parser you use follows tricks inside a document, so a '
        'crafted file can read your files or use up all the memory.',
    spot:
        'Look for xml.etree, xml.dom, xml.sax, minidom or lxml parsing '
        'files that came from users or the network.',
    avoid:
        'Parse with the defusedxml package (defusedxml.ElementTree.parse) '
        'instead of the standard library parsers.',
  ),
  'archive_extraction': PatternExplainer(
    what:
        'Your code unpacks an archive without checking the file names in '
        'it, so a crafted archive can write files outside your folder.',
    spot: 'Look for tarfile.extractall() and extract() on files you received.',
    avoid:
        'Check each member name stays inside the target folder before '
        "extracting, or pass filter='data' to extractall() (Python 3.12+).",
  ),
  'unescaped_html': PatternExplainer(
    what:
        'Your code writes text into a web page without escaping it, so a '
        'visitor can add their own script that runs for other visitors.',
    spot:
        'Look for mark_safe(), Markup(), autoescape off, | safe in templates '
        'and HTML built with f-strings.',
    avoid:
        'Let the template engine escape values (leave autoescape on) and '
        'drop mark_safe() unless the text is a fixed string you wrote.',
  ),
  'weak_random': PatternExplainer(
    what:
        'The random numbers you use can be predicted, so they are not safe '
        'for tokens, passwords or anything an attacker must not guess.',
    spot:
        'Look for random.random(), randint(), choice() or random.seed() '
        'used to make tokens, codes or keys.',
    avoid:
        'Use the secrets module (secrets.token_urlsafe(), secrets.choice()) '
        'for anything that has to stay secret.',
  ),
  'missing_timeout': PatternExplainer(
    what:
        'Your code calls another server without a time limit, so one slow '
        'server can leave your app waiting forever.',
    spot:
        'Look for requests.get(), requests.post() and similar calls with no '
        'timeout= argument.',
    avoid:
        'Add a timeout to every call, for example requests.get(url, '
        'timeout=10), and handle the timeout error.',
  ),
  'debug_mode': PatternExplainer(
    what:
        'Your app runs in debug mode, which can show visitors your code and '
        'settings, and in some setups lets them run commands.',
    spot: 'Look for debug=True in app.run() or DEBUG = True in settings.',
    avoid:
        'Turn debug off in production and read it from an environment '
        'variable that is off unless you set it on your own machine.',
  ),
  'open_binding': PatternExplainer(
    what:
        'Your server listens on every network interface, so anyone who can '
        'reach the machine can reach it, not only you.',
    spot: 'Look for "0.0.0.0" or "::" as the host in run() or bind() calls.',
    avoid:
        'Bind to "127.0.0.1" while developing, and open it wider only '
        'behind a proxy or firewall that you control.',
  ),
  'temp_files': PatternExplainer(
    what:
        'Your code uses a fixed, guessable name in a shared temporary '
        'folder, so another user can swap the file before you read it.',
    spot: 'Look for paths that start with /tmp/ or /var/tmp/ in open() calls.',
    avoid:
        'Create files with tempfile.NamedTemporaryFile() or '
        'tempfile.mkstemp() so the name is unique and only you can open it.',
  ),
  'hardcoded_secrets': PatternExplainer(
    what:
        'A password, key or token is written in your code, so anyone who '
        'can read the code, or its history, can use it.',
    spot:
        'Look for strings assigned to names like password, secret, token or '
        'api_key, and default arguments that hold a password.',
    avoid:
        'Move the secret into an environment variable or a secrets store, '
        'read it at start-up, and replace the one already in your history.',
  ),
  'tls_verification': PatternExplainer(
    what:
        'Your code skips the check that a server is who it claims to be, so '
        'someone on the network can pose as that server.',
    spot:
        'Look for verify=False, ssl._create_unverified_context() and '
        'CERT_NONE.',
    avoid:
        'Remove verify=False and use the default context. If you use a '
        'private certificate, point verify= at its file instead.',
  ),
  'plaintext_protocols': PatternExplainer(
    what:
        'Your code talks over a protocol that sends everything unencrypted, '
        'so anyone on the path can read or change it.',
    spot: 'Look for telnetlib, ftplib, smtplib without TLS and http:// URLs.',
    avoid:
        'Switch to an encrypted version: SFTP or FTPS for files, SSH for '
        'remote shells, and https:// for web addresses.',
  ),
  'url_schemes': PatternExplainer(
    what:
        'Your code opens a URL that may come from a visitor without '
        'checking its scheme, so it can be made to read local files.',
    spot: 'Look for urlopen() or urlretrieve() called with a variable URL.',
    avoid:
        'Check the URL starts with https:// (or http://) before opening it, '
        'or use the requests library, which only fetches web addresses.',
  ),
  'weak_crypto': PatternExplainer(
    what:
        'Your code uses a hash or cipher that is broken, so attackers can '
        'reverse the hash or forge matching data.',
    spot:
        'Look for hashlib.md5(), hashlib.sha1(), DES, RC4 and ECB mode, '
        'especially around passwords.',
    avoid:
        'Hash passwords with bcrypt, scrypt or argon2, use SHA-256 or '
        'stronger for checksums, and use AES-GCM to encrypt.',
  ),
  'assert_checks': PatternExplainer(
    what:
        'Your code relies on assert for a security check, and Python '
        'removes every assert when it runs with the -O option.',
    spot:
        'Look for assert statements that check a login, a permission or '
        'user input.',
    avoid:
        'Replace the assert with an if that raises an error, such as '
        'if not user.is_admin: raise PermissionError.',
  ),
  'swallowed_errors': PatternExplainer(
    what:
        'Your code catches an error and carries on without a trace, so '
        'failures stay hidden and real problems go unnoticed.',
    spot: 'Look for except blocks that only say pass or continue.',
    avoid:
        'Catch the specific error you expect and log it, or let it go up. '
        'Never leave an except block empty.',
  ),
  'file_permissions': PatternExplainer(
    what:
        'Your code makes a file readable or writable by every user on the '
        'machine, so any account can read or change it.',
    spot: 'Look for os.chmod() or os.umask() with modes like 0o777 or 0o666.',
    avoid:
        'Use the narrowest mode that works, such as 0o600 for private files '
        'and 0o750 for folders only your group needs.',
  ),
  'missing_rate_limit': PatternExplainer(
    what:
        'Anyone can try passwords or codes against this route as fast as '
        'your server answers.',
    spot:
        'Look for login, reset, sign-up and code-check routes with no limiter '
        'decorator or middleware.',
    avoid:
        'Add a per-route limit (for example 5 a minute) with your '
        "framework's limiter and lock the account after repeated failures.",
  ),
  'mfa_gaps': PatternExplainer(
    what:
        'The second sign-in step is missing, switched off or has a shortcut '
        'that always works.',
    spot:
        'Look for fixed codes like 000000, MFA flags set to false, and '
        'password logins with no code step.',
    avoid:
        'Remove the shortcut, verify codes with a TOTP library, and require a '
        'second factor for admins.',
  ),
  'missing_auth': PatternExplainer(
    what:
        'Nothing in the route, its router or the app checks who the caller is.',
    spot:
        'Look for routes that change data or return private data with no '
        'login decorator, dependency or middleware.',
    avoid:
        'Add a sign-in check to the route or once for the whole router, and '
        'keep public routes read-only.',
  ),
  'cookie_flags': PatternExplainer(
    what:
        'Session cookies are sent without the flags that keep scripts and '
        'plain HTTP away from them.',
    spot:
        'Look for Secure or HttpOnly set to false, or session cookies set '
        'without options.',
    avoid:
        'Set Secure, HttpOnly and SameSite=Lax on every cookie that holds a '
        'session or token.',
  ),
  'cors_wildcard': PatternExplainer(
    what:
        'Your API tells browsers that any website may call it, sometimes with '
        "the user's cookies.",
    spot:
        "Look for origin '*' or an echoed Origin header together with "
        'credentials enabled.',
    avoid:
        'List the exact origins that may call the API and keep credentials '
        'off unless they need cookies.',
  ),
};
