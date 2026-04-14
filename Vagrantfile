Vagrant.configure("2") do |config|
  config.vm.box = "ubuntu/jammy64"

  # CRLF 제거 후 실행하는 헬퍼
  def run_script(vm, script_path, env_vars = "")
    vm.vm.provision "shell", inline: <<-SHELL
      sed 's/\\r//' /vagrant/#{script_path} > /tmp/#{File.basename(script_path)}
      chmod +x /tmp/#{File.basename(script_path)}
      #{env_vars} bash /tmp/#{File.basename(script_path)}
    SHELL
  end

  config.vm.define "master" do |m|
    m.vm.hostname = "master"
    m.vm.network "private_network", ip: "192.168.56.10"
    m.vm.provider "virtualbox" do |vb|
      vb.name   = "k8s-master"
      vb.memory = 2048
      vb.cpus   = 2
    end
    run_script(m, "scripts/common.sh")
    run_script(m, "scripts/master.sh", "MASTER_IP=192.168.56.10 POD_CIDR=10.244.0.0/16")
  end

  [1, 2].each do |i|
    config.vm.define "worker#{i}" do |w|
      w.vm.hostname = "worker#{i}"
      w.vm.network "private_network", ip: "192.168.56.1#{i}"
      w.vm.provider "virtualbox" do |vb|
        vb.name   = "k8s-worker#{i}"
        vb.memory = 2048
        vb.cpus   = 2
      end
      run_script(w, "scripts/common.sh")
      run_script(w, "scripts/worker.sh")
    end
  end
end
