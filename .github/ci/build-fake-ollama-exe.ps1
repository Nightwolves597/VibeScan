<#
.SYNOPSIS
  CI helper: build a stand-in for the bundled Ollama, <Root>\.tools\ollama\ollama.exe (plus .complete and model.txt),
  so that run.ps1 starts it ITSELF (Start-OllamaProcess -> Start-ProcessInJob with log files) instead of reusing a
  server that is already running. No product code is touched: run.ps1 finds the file the way it finds a real install.

  The stand-in is a real console executable compiled with Add-Type (C#, Windows PowerShell 5.1). It behaves like
  "ollama serve" as far as run.ps1 cares:
    - the only accepted argument is "serve"
    - it listens on 127.0.0.1:<port of OLLAMA_HOST, default 11434>
    - GET /api/tags answers the model named in model.txt next to the exe, GET /api/version answers 0.40.8
    - it writes one line to stdout and one to stderr (run.ps1 redirects both into data\logs)
    - it records what it saw (OLLAMA_MODELS, OLLAMA_HOST, OLLAMA_NO_CLOUD, working directory, arguments, pid) in
      seen.txt next to the exe, before it starts listening, so a test can assert what reached the child
#>
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Model
)
$ErrorActionPreference = 'Stop'

$source = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace VibeCI {
    public static class FakeOllama {
        private static string model = "";

        private static string Env(string name) {
            string v = Environment.GetEnvironmentVariable(name);
            if (v == null) { return "<unset>"; }
            return v;
        }

        public static int Main(string[] args) {
            string dir = AppDomain.CurrentDomain.BaseDirectory;
            if (args.Length != 1 || args[0] != "serve") {
                Console.Error.WriteLine("fake ollama: expected the single argument serve, got: " + string.Join(" ", args));
                return 2;
            }
            string modelFile = Path.Combine(dir, "model.txt");
            if (File.Exists(modelFile)) { model = File.ReadAllText(modelFile).Trim(); }
            int port = 11434;
            string host = Environment.GetEnvironmentVariable("OLLAMA_HOST");
            if (!string.IsNullOrEmpty(host)) {
                int colon = host.LastIndexOf(':');
                int parsed;
                if (colon >= 0 && int.TryParse(host.Substring(colon + 1), out parsed)) { port = parsed; }
            }
            string seen = "OLLAMA_MODELS=" + Env("OLLAMA_MODELS") + "\r\n"
                + "OLLAMA_HOST=" + Env("OLLAMA_HOST") + "\r\n"
                + "OLLAMA_NO_CLOUD=" + Env("OLLAMA_NO_CLOUD") + "\r\n"
                + "cwd=" + Directory.GetCurrentDirectory() + "\r\n"
                + "args=" + string.Join(" ", args) + "\r\n"
                + "pid=" + System.Diagnostics.Process.GetCurrentProcess().Id + "\r\n";
            File.WriteAllText(Path.Combine(dir, "seen.txt"), seen);
            TcpListener listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            Console.Out.WriteLine("fake ollama listening on 127.0.0.1:" + port);
            Console.Error.WriteLine("fake ollama stderr line");
            while (true) {
                TcpClient client = listener.AcceptTcpClient();
                ThreadPool.QueueUserWorkItem(Handle, client);
            }
        }

        private static void Handle(object state) {
            using (TcpClient client = (TcpClient)state) {
                try {
                    client.ReceiveTimeout = 5000;
                    NetworkStream stream = client.GetStream();
                    StringBuilder request = new StringBuilder();
                    byte[] buffer = new byte[4096];
                    while (request.ToString().IndexOf("\r\n\r\n") < 0 && request.Length < 16384) {
                        int n = stream.Read(buffer, 0, buffer.Length);
                        if (n <= 0) { break; }
                        request.Append(Encoding.ASCII.GetString(buffer, 0, n));
                    }
                    string[] parts = request.ToString().Split('\n')[0].Trim().Split(' ');
                    string path = "";
                    if (parts.Length > 1) { path = parts[1]; }
                    string status = "200 OK";
                    string body = "{}";
                    if (path == "/api/tags") {
                        if (model.Length > 0) { body = "{\"models\":[{\"name\":\"" + model + "\"}]}"; }
                        else { body = "{\"models\":[]}"; }
                    } else if (path == "/api/version") {
                        body = "{\"version\":\"0.40.8\"}";
                    } else {
                        status = "404 Not Found";
                    }
                    byte[] payload = Encoding.UTF8.GetBytes(body);
                    string head = "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: "
                        + payload.Length + "\r\nConnection: close\r\n\r\n";
                    byte[] headBytes = Encoding.ASCII.GetBytes(head);
                    stream.Write(headBytes, 0, headBytes.Length);
                    stream.Write(payload, 0, payload.Length);
                    stream.Flush();
                } catch (Exception) {
                }
            }
        }
    }
}
'@

$dir = Join-Path $Root '.tools\ollama'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'ollama.exe'
if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
$sw = [System.Diagnostics.Stopwatch]::StartNew()
Add-Type -TypeDefinition $source -OutputAssembly $exe -OutputType ConsoleApplication -ReferencedAssemblies 'System.dll'
if (-not (Test-Path -LiteralPath $exe)) { throw "the compiler did not produce $exe" }
Write-Host "built the stand-in $exe ($((Get-Item -LiteralPath $exe).Length) bytes) in $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s"
$enc = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $dir 'model.txt'), $Model, $enc)
[System.IO.File]::WriteAllText((Join-Path $dir '.complete'), "complete ci`n", $enc)
foreach ($stale in @('seen.txt')) {
    if (Test-Path -LiteralPath (Join-Path $dir $stale)) { Remove-Item -LiteralPath (Join-Path $dir $stale) -Force }
}
