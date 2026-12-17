use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);
use PVE::QemuServer::Monitor qw(mon_cmd);
use Sys::Hostname qw(hostname);

# Read only the configured local guests. The unprivileged renderer owns the textfile.
local $/;
open my $config, '<', '/etc/neurwerk/proxmox-vms.json' or die $!;
my $guests = decode_json(<$config>)->{guests};
my $resources = decode_json(<STDIN>);
my ($node) = split /\./, hostname();
for my $vm (@$resources) {
    next unless $vm->{type} eq 'qemu' && $vm->{node} eq $node && $vm->{status} eq 'running';
    my $id = $vm->{vmid};
    next unless $id =~ /\A[1-9][0-9]+\z/ && exists $guests->{$id};
    $vm->{balloon_stats} = eval {
        mon_cmd($id, 'qom-get', path => '/machine/peripheral/balloon0',
            property => 'guest-stats', timeout => 1);
    };
    next unless -S "/run/qemu-server/$id.qga";
    $vm->{filesystems} = eval { mon_cmd($id, 'guest-get-fsinfo', timeout => 1) };
}
print encode_json($resources);
