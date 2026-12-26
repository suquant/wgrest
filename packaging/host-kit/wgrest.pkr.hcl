# An image that holds no key, password or closed file: wgrest is installed at each machine's
# first boot. DIGITALOCEAN_TOKEN is read from the environment.
packer {
  required_plugins {
    digitalocean = {
      source  = "github.com/digitalocean/digitalocean"
      version = ">= 1.4.0"
    }
  }
}

source "digitalocean" "wgrest" {
  image         = "ubuntu-24-04-x64"
  region        = "ams3"
  size          = "s-1vcpu-512mb-10gb"
  ssh_username  = "root"
  snapshot_name = "wgrest-3"
}

build {
  sources = ["source.digitalocean.wgrest"]

  provisioner "shell" {
    inline = ["cloud-init status --wait", "mkdir -p /etc/wgrest"]
  }

  provisioner "file" {
    source      = "host.conf"
    destination = "/etc/wgrest/host.conf"
  }

  provisioner "file" {
    source      = "first-boot.sh"
    destination = "/var/lib/cloud/scripts/per-instance/wgrest.sh"
  }

  provisioner "shell" {
    inline = [
      "chmod 0755 /var/lib/cloud/scripts/per-instance/wgrest.sh",
      "printf '#!/bin/sh\\n[ ! -x /usr/local/bin/wgrest ] || echo \"Your VPN is ready. Run: wgrest setup-link\"\\n' >/etc/update-motd.d/99-wgrest",
      "chmod 0755 /etc/update-motd.d/99-wgrest",
      "cloud-init clean --logs --seed",
    ]
  }
}
