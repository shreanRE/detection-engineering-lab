rule Android_Fake_mParivahan_Veltrix_Dex
{
    meta:
        description = "Fake mParivahan / eChallan Android banker (com.veltrix.documents), matched on DEX strings"
        author = "Shrean"
        date = "2026-12-28"
        reference_sha256 = "7166d58431e89d7db1ba039acf2d6d89834a331f2af08c38b23eb692f7f465dc"
        note = "Scan extracted classes*.dex files. Strings are compressed inside the APK."

    strings:
        $pkg = "Lcom/veltrix/documents/" ascii
        $c2  = "nexus-panel.in" ascii

        $ui1 = "SUCCESS_ON_ATTEMPT" ascii
        $ui2 = "activity_wrong_upi_pin" ascii
        $ui3 = "upi_pin_1" ascii
        $ui4 = "upi_pin_2" ascii
        $ui5 = "card_cvv" ascii

        $f1 = "SmsRealtimeUploadWorker" ascii
        $f2 = "CallForwardingHelper" ascii
        $f3 = "OutboxSmsExecutor" ascii
        $f4 = "NEXUS_SMS_SENT" ascii
        $f5 = "NEXUS_OUTBOX" ascii

    condition:
        uint32(0) == 0x0a786564 and        // "dex\n"
        (
            ($c2 and ($pkg or 1 of ($f*))) or
            ($pkg and 2 of ($ui*) and 1 of ($f*)) or
            (3 of ($ui*) and 2 of ($f*))   // survives a new package name and domain
        )
}
