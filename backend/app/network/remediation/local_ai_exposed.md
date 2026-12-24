A local AI server ({service}) on {host}:{port} is reachable from other machines. Anyone who can reach it can use your hardware, read the prompts and files you give it and change its models.

1. Bind it to 127.0.0.1: for Ollama set the environment variable `OLLAMA_HOST=127.0.0.1` (Windows: System Properties > Environment Variables, then restart Ollama); in LM Studio turn off "Serve on Local Network".
2. Gradio: `launch(server_name="127.0.0.1", share=False, auth=...)`; Streamlit: `--server.address 127.0.0.1`.
3. Block port {port} from other machines. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
