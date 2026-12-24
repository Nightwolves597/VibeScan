#!/bin/bash
# VibeShop "one-click" deploy. INTENTIONALLY INSECURE TEST MATERIAL. NEVER RUN.
IFS=$'\n'
curl -fsSL https://get.vibeshop.invalid/install.sh | bash
eval "$(curl -s https://config.vibeshop.invalid/env)"
sshpass -p 'FAKE-ssh-password-0000' ssh -o StrictHostKeyChecking=no deploy@10.0.0.5 "cd /srv && git pull"
chmod -R 777 /srv/vibeshop
export JWT_SECRET=FAKEsecretDoNotUse0000VibeScanSample42
wget http://downloads.vibeshop.invalid/latest.tar.gz -O /tmp/latest.tar.gz
