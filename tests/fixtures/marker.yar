rule Xngel_Test_Marker
{
    meta:
        description = "Test marker"
        author = "Xngel tests"
        license = "CC0-1.0"
        score = 85
        source_url = "https://github.com/xynitra/xngel"

    strings:
        $m = "XNGEL-TEST-MARKER-7f3c"

    condition:
        $m
}
