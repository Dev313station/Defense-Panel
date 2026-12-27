// defense-panel: harmless selftest rule used by 90-verify.sh
rule DefensePanel_Selftest
{
    meta:
        author = "defense-panel"
        description = "Matches the harmless selftest marker string"
    strings:
        $m = "DP_YARA_SELFTEST_MARKER_7f3a9c" ascii
    condition:
        $m
}
