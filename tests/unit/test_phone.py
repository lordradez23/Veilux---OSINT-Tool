"""
Unit tests — Phone Intelligence
"""

import pytest
from veilux_ng.features.phone_analysis import PhoneAnalysis

_analyzer = PhoneAnalysis()


class TestPhoneValidation:
    def test_valid_mtn(self):
        r = _analyzer.analyze("08031234567")
        assert r.is_valid is True
        assert r.carrier_name == "MTN"

    def test_valid_glo(self):
        r = _analyzer.analyze("08051234567")
        assert r.is_valid is True
        assert r.carrier_name == "Glo"

    def test_valid_airtel(self):
        r = _analyzer.analyze("08021234567")
        assert r.is_valid is True
        assert r.carrier_name == "Airtel"

    def test_valid_9mobile(self):
        r = _analyzer.analyze("08091234567")
        assert r.is_valid is True
        assert r.carrier_name == "9mobile"

    def test_valid_with_country_code(self):
        assert _analyzer.analyze("+2348031234567").is_valid is True

    def test_invalid_too_short(self):
        assert _analyzer.analyze("0803123").is_valid is False

    def test_invalid_letters(self):
        assert _analyzer.analyze("0803ABCDEFG").is_valid is False

    def test_invalid_empty(self):
        assert _analyzer.analyze("").is_valid is False

    def test_normalized_e164(self):
        assert _analyzer.analyze("08031234567").normalized == "+2348031234567"

    def test_prefix_extracted(self):
        assert _analyzer.analyze("08031234567").prefix == "0803"


class TestModuleResultBase:
    def test_module_field_set(self):
        r = _analyzer.analyze("08031234567")
        assert r.module == "phone_analysis"

    def test_input_value_field_set(self):
        r = _analyzer.analyze("08031234567")
        assert r.input_value == "08031234567"

    def test_timestamp_present(self):
        r = _analyzer.analyze("08031234567")
        assert r.timestamp != ""

    def test_invalid_phone_module_field(self):
        r = _analyzer.analyze("000")
        assert r.module == "phone_analysis"


class TestMobileRegion:
    # 0903/0901 also start with 09, the old Abuja landline code
    @pytest.mark.parametrize("number", [
        "08031234567", "08051234567", "07031234567", "09031234567", "+2349011234567",
    ])
    def test_mobile_has_no_region(self, number):
        report = _analyzer.analyze(number)
        assert report.region is None
        assert "cannot be determined" in report.region_note

    def test_unknown_prefix_no_crash(self):
        assert _analyzer.analyze("08991234567") is not None


class TestVeriphone:
    def test_veriphone_fields_present_on_report(self, mocker):
        mocker.patch(
            "veilux_ng.features.phone_analysis.PhoneAnalysis._check_veriphone",
            return_value=(True, "mobile", "MTN Nigeria", "Nigeria"),
        )
        r = _analyzer.analyze("08031234567")
        assert r.veriphone_valid is True
        assert r.veriphone_line_type == "mobile"
        assert r.veriphone_carrier == "MTN Nigeria"
        assert r.veriphone_country == "Nigeria"

    def test_veriphone_unavailable_does_not_crash(self, mocker):
        mocker.patch(
            "veilux_ng.features.phone_analysis.PhoneAnalysis._check_veriphone",
            return_value=(None, None, None, None),
        )
        r = _analyzer.analyze("08031234567")
        assert r.veriphone_valid is None
        assert r.veriphone_line_type is None

    def test_veriphone_not_called_for_invalid_number(self, mocker):
        mock = mocker.patch(
            "veilux_ng.features.phone_analysis.PhoneAnalysis._check_veriphone",
        )
        _analyzer.analyze("000")
        mock.assert_not_called()


class TestNccAllocation:
    # From https://ncc.gov.ng/operators/mobile-number-allocation-table
    @pytest.mark.parametrize("number,operator", [
        ("07041234567", "MTN"), ("07071234567", "MTN"), ("09041234567", "Airtel"),
        ("09151234567", "Glo"), ("08041234567", "M-Tel"), ("08010123456", "MAFAB"),
        ("07020123456", "Smile"), ("07025123456", "MTN (formerly Visafone)"),
    ])
    def test_operator(self, number, operator):
        r = _analyzer.analyze(number)
        assert (r.carrier_name, r.carrier_source, r.is_valid) == (operator, "NCC allocation table", True)

    @pytest.mark.parametrize("number", ["07091234567", "08191234567", "07021123456", "08015123456"])
    def test_withdrawn_or_unallocated_block_is_not_valid(self, number):
        r = _analyzer.analyze(number)
        assert (r.carrier_name, r.is_valid) == ("Not allocated", False)
        assert "NCC lists" in r.notes

    @pytest.mark.parametrize("number", ["07001234567", "08001234567"])
    def test_shared_ranges_name_no_operator(self, number):
        r = _analyzer.analyze(number)
        assert r.network_type == "Special service"
        assert "shared" in r.carrier_name

    def test_range_newer_than_the_table_uses_the_library(self):
        assert _analyzer.analyze("09101234567").carrier_source == "phonenumbers library"

    def test_owner_is_never_looked_up(self):
        assert "confidential" in _analyzer.analyze("08031234567").owner_note


class TestLandline:
    @pytest.mark.parametrize("number,expected", [
        ("02012345678",    "Lagos"),
        ("+2342012345678", "Lagos"),
        ("0209 234 5678",  "Abuja"),
        ("02064234567",    "Kano"),
        # old style, converted by adding 020
        ("012345678",      "Lagos"),
        ("031234567",      "Ilorin"),
        ("052234567",      "Benin"),
        ("064234567",      "Kano"),
        ("076234567",      "Maiduguri"),
        ("084234567",      "Port Harcourt"),
        ("092345678",      "Abuja"),
    ])
    def test_landline_regions(self, number, expected):
        r = _analyzer.analyze(number)
        assert (r.region, r.network_type, r.is_valid) == (expected, "Landline", True)

    def test_old_and_new_style_normalise_alike(self):
        assert _analyzer.analyze("042234567").normalized == "+2342042234567"
        assert _analyzer.analyze("02042234567").normalized == "+2342042234567"

    def test_unknown_area_code_gives_no_region(self):
        r = _analyzer.analyze("02081234567")
        assert r.region is None
        assert r.country == "Nigeria"

    def test_truncated_mobile_is_not_a_valid_landline(self):
        assert _analyzer.analyze("0803123456").is_valid is False
        assert _analyzer.analyze("080312345").is_valid is False

    def test_landline_auto_detected(self):
        from veilux_ng import VeiluxEngine
        assert VeiluxEngine._detect_type("0201 234 5678") == "phone"
