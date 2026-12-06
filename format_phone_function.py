    def _format_phone_for_topup(self, phone: str, country_code: str = "NG") -> str:
        """Format a phone number for a one-time top-up.

        Normalizes user input (strip spaces, dashes, leading zeros, etc.),
        prepends the country code if absent, and validates against the
        country's expected length. Returns "" for anything unusable.
        """
        if not phone:
            return ""

        clean = re.sub(r"[^0-9]", "", phone)
        if not clean:
            return ""

        country_code = country_code.upper().strip()

        # ─────────────────────────────────────────────────────────────
        # Same country-format table used by _format_phone_for_schedule.
        # (country_code, min_total_digits, max_total_digits)
        # ─────────────────────────────────────────────────────────────
        COUNTRY_FORMATS = {
            # North America
            "US": ("1",   11, 11), "CA": ("1",   11, 11),
            # Europe
            "GB": ("44",  12, 12), "IE": ("353", 11, 12), "FR": ("33",  11, 11),
            "DE": ("49",  11, 13), "IT": ("39",  11, 13), "ES": ("34",  11, 11),
            "PT": ("351", 11, 12), "NL": ("31",  11, 11), "BE": ("32",  11, 12),
            "AT": ("43",  11, 13), "CH": ("41",  11, 11), "SE": ("46",  11, 12),
            "NO": ("47",  10, 10), "DK": ("45",  10, 10), "FI": ("358", 12, 12),
            "PL": ("48",  11, 11), "CZ": ("420", 12, 12), "HU": ("36",  11, 11),
            "GR": ("30",  12, 12), "RO": ("40",  11, 11),
            # Asia-Pacific
            "AU": ("61",  11, 11), "NZ": ("64",  10, 11), "JP": ("81",  11, 11),
            "CN": ("86",  13, 13), "HK": ("852", 11, 11), "SG": ("65",  10, 10),
            "MY": ("60",  11, 12), "TH": ("66",  11, 11), "VN": ("84",  11, 12),
            "PH": ("63",  12, 12), "ID": ("62",  11, 13), "IN": ("91",  12, 12),
            "PK": ("92",  12, 12), "BD": ("880", 13, 13), "LK": ("94",  11, 11),
            "KR": ("82",  11, 12), "TW": ("886", 12, 12),
            # Middle East / North Africa
            "AE": ("971", 12, 12), "SA": ("966", 12, 12), "QA": ("974", 11, 11),
            "KW": ("965", 11, 11), "BH": ("973", 11, 11), "OM": ("968", 11, 11),
            "JO": ("962", 12, 12), "LB": ("961", 10, 11), "IL": ("972", 12, 12),
            "TR": ("90",  12, 12), "EG": ("20",  12, 12), "MA": ("212", 12, 12),
            "DZ": ("213", 12, 12), "TN": ("216", 11, 11),
            # Latin America
            "BR": ("55",  12, 13), "MX": ("52",  12, 13), "AR": ("54",  12, 13),
            "CL": ("56",  11, 11), "CO": ("57",  12, 12), "PE": ("51",  11, 11),
            "VE": ("58",  12, 12), "EC": ("593", 12, 12), "UY": ("598", 11, 12),
            "PY": ("595", 12, 12), "BO": ("591", 11, 11),
            # Sub-Saharan Africa
            "NG": ("234", 13, 13), "GH": ("233", 12, 12), "KE": ("254", 12, 12),
            "ZA": ("27",  11, 11), "TZ": ("255", 12, 12), "UG": ("256", 12, 12),
            "RW": ("250", 12, 12), "ET": ("251", 12, 12), "MW": ("265", 12, 12),
            "ZM": ("260", 12, 12), "ZW": ("263", 12, 12), "MZ": ("258", 12, 12),
            "CM": ("237", 12, 12), "CI": ("225", 11, 11), "SN": ("221", 12, 12),
            "AO": ("244", 12, 12),
        }

        entry = COUNTRY_FORMATS.get(country_code)
        if not entry:
            logger.warning(f"Topup: no phone format defined for '{country_code}'")
            return ""

        target_cc, min_len, max_len = entry

        # 1. Strip leading zeros (users type local-style: 08036939103, 07719497751)
        while clean.startswith("0"):
            clean = clean[1:]

        # 2. Prepend the country code if not already present
        if not clean.startswith(target_cc):
            clean = target_cc + clean

        # Sandbox only: let Monnify's 12-digit test number through (ignored when MONNIFY_ENV=live).
        test = os.getenv("MONNIFY_TEST_PHONE", "").strip()
        if (test and country_code == "NG" and os.getenv("MONNIFY_ENV", "sandbox").strip().lower() != "live"
                and clean == "234" + test[1:]):
            return clean

        # 3. Validate length — reject rather than truncate
        actual_len = len(clean)
        if actual_len < min_len or actual_len > max_len:
            logger.warning(
                f"Topup: {country_code} phone '{phone}' normalized to '{clean}' "
                f"({actual_len} digits), outside expected range {min_len}-{max_len}"
            )
            return ""

        return clean
