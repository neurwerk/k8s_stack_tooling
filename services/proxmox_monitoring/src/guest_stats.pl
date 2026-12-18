use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);
use PVE::QemuServer::Monitor qw(mon_cmd);
use Sys::Hostname qw(hostname);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

# Read only the configured local guests. The unprivileged renderer owns the textfile.
# Reserve time within the unit's 12s timeout for the last RPC and publication.
my $deadline = clock_gettime(CLOCK_MONOTONIC) + 8;
local $/;
open my $config, '<', '/etc/neurwerk/proxmox-vms.json' or die $!;
my $guests = decode_json(<$config>)->{guests};
my $resources = decode_json(<STDIN>);
my ($node) = split /\./, hostname();
my @agents;
for my $vm (@$resources) {
    last if clock_gettime(CLOCK_MONOTONIC) >= $deadline;
    next unless $vm->{type} eq 'qemu' && $vm->{node} eq $node && $vm->{status} eq 'running';
    my $id = $vm->{vmid};
    next unless $id =~ /\A[1-9][0-9]+\z/ && exists $guests->{$id};
    $vm->{balloon_stats} = eval {
        mon_cmd($id, 'qom-get', path => '/machine/peripheral/balloon0',
            property => 'guest-stats', timeout => 1);
    };
    push @agents, $vm if -S "/run/qemu-server/$id.qga";
}
# Slow guest agents must not prevent other guests' balloon readings.
for my $vm (@agents) {
    last if clock_gettime(CLOCK_MONOTONIC) >= $deadline;
    my $id = $vm->{vmid};
    $vm->{filesystems} = eval { mon_cmd($id, 'guest-get-fsinfo', timeout => 1) };
}
print encode_json($resources);
