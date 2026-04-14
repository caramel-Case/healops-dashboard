#!/bin/bash
set -e

echo "Waiting for join-command..."
for i in $(seq 1 60); do
  if [ -f /vagrant/join-command.sh ]; then
    break
  fi
  sleep 5
done

if [ ! -f /vagrant/join-command.sh ]; then
  echo "ERROR: join-command.sh not found after 5 minutes" >&2
  exit 1
fi

bash /vagrant/join-command.sh
echo "Worker joined successfully"
