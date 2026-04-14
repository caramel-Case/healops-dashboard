#!/bin/bash                                                                                                                                                                                                                                    
  set -e                                                    
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg lsb-release
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg                                                                                                                                        
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null                                 
  apt-get update -qq                                                                                                                                                                                                                             
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io                                                                                                                                                                                   
  usermod -aG docker vagrant                                                                                                                                                                                                                     
  cd /vagrant                                               
  docker build -t healops-dashboard:latest .                                                                                                                                                                                                     
  docker rm -f healops 2>/dev/null || true                  
  docker run -d --name healops --restart unless-stopped -p 8501:8501 healops-dashboard:latest