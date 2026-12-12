rule mutant_v4_miner
{
    meta:
        description = "mutant-v4: Rust Linux miner with signed config trailer, own command protocol and DNS TXT fallback"
        author = "its-pickle-rickk"
        date = "2026-12-12"
        reference = "https://github.com/its-pickle-rickk/MutantV4"
        hash1 = "99070826ccf84d064f59e6631e45fc0bad7ed2f9906d357d431ed652b1617bd2"
        hash2 = "aeaed36f4f4d5a71f41004865d0c1c92fbe45998e0f9a6853c9c98f0733ce074"
        hash3 = "8f436034a5c03a232c13f207f0907455c3c38df614fc0daab19d17397931fae6"
        hash4 = "afba156a617c5dea97d420f4155efd3ba1dcdda7d3fee2b24ef4930b3abadd50"
        hash5 = "c9606fd3e684d9192944651e1514f71d5df0131a81c0c66fc3afa9f48bf6b57c"

    strings:
        // Config trailer magic — 8 bytes, appears at EOF region
        $cfg_magic = "MUT4CFG1"

        // Command protocol message paths
        $mob_hello = "mob/hello/v1"
        $mob_cmd   = "mob/cmd/v1"
        $mob_scan  = "mob/scan/v1"

        // Command protocol frame markers
        $frame_hello = "MOBHELLO1"
        $frame_cmd   = "MOBCMD1"
        $frame_scan  = "MOBSCAN1"
        $frame_tel   = "MOBTEL1"
        $frame_fdl   = "MOBFDL1"

        // Transport module name
        $ghost_xport = "ghost_transport"

        // Process-name camouflage and lock file
        $proc_name = "[kworker/0:1]"
        $proc_lock = "/var/tmp/.kworker.lock"

        // Fileless execution flag
        $ps_fileless = "PS_FILELESS"

        // Self-identification string
        $self_id = "mutant-v4"

    condition:
        uint32(0) == 0x464c457f  // ELF magic
        and $cfg_magic
        and 3 of ($mob_*, $frame_*)
        and ($ghost_xport or $ps_fileless)
        and ($proc_name or $proc_lock or $self_id)
}
