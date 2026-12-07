import unittest
from datetime import date

import finder


class FinderTests(unittest.TestCase):
    def test_expiry_iso_date(self):
        self.assertEqual(
            finder.parse_expiry_date("Offer expires: 2027-01-04"),
            date(2027, 1, 4),
        )

    def test_expiry_english_date(self):
        self.assertEqual(
            finder.parse_expiry_date("Giveaway ends January 4, 2027 at 11:59 PM EST"),
            date(2027, 1, 4),
        )

    def test_tracking_parameters_removed(self):
        self.assertEqual(
            finder.normalize_url("https://example.com/promo/?utm_source=x&code=ABC#top"),
            "https://example.com/promo?code=ABC",
        )

    def test_promo_code_extraction(self):
        self.assertIn("BEEPBOOP", finder.extract_codes("Use promo code: BEEPBOOP today"))
        self.assertEqual(finder.extract_codes("Promo codes and discount codes are listed"), [])

    def test_same_public_code_deduplicates(self):
        a = finder.dedupe_key("Windscribe offer", ["BEEPBOOP"], ["promo_code"])
        b = finder.dedupe_key("Community post about Windscribe", ["BEEPBOOP"], ["promo_code"])
        self.assertEqual(a, b)

    def test_reference_page_is_not_an_active_offer(self):
        self.assertEqual(
            finder.status_for("Windscribe lifetime FAQ", None, None, "official_page", "reference"),
            "reference_only",
        )

    def test_trust_labels(self):
        self.assertEqual(finder.source_trust_label(100), "official")
        self.assertEqual(finder.source_trust_label(85), "high")
        self.assertEqual(finder.source_trust_label(70), "medium")
        self.assertEqual(finder.source_trust_label(40), "low")

    def test_email_redaction(self):
        safe = finder.redact_personal_data("Contact person@example.com for details")
        self.assertNotIn("person@example.com", safe)
        self.assertIn("[email redacted]", safe)

    def test_expired_explicit_date(self):
        self.assertEqual(
            finder.status_for(
                "Offer expires 2026-01-04",
                date(2026, 1, 4),
                None,
                "community_rss",
                "offer",
            ),
            "expired_or_ended",
        )

    def test_reference_score_does_not_claim_active_promotion(self):
        self.assertEqual(
            finder.status_for(
                "Lifetime Pro contests",
                None,
                None,
                "official_page",
                "reference",
            ),
            "reference_only",
        )

    def test_code_dedupe_ignores_category_variation(self):
        a = finder.dedupe_key("Official Windscribe promo", ["BEEPBOOP"], ["promo_code"])
        b = finder.dedupe_key("Windscribe free plan", ["BEEPBOOP"], ["free_plan", "promo_code"])
        self.assertEqual(a, b)

    def test_youtube_title_filter_ignores_generic_channel_video(self):
        source = {
            "source_kind": "official_youtube",
            "match_title_only": True,
            "match_any": ["giveaway", "contest", "promo", "free pro", "lifetime", "voucher"],
        }
        self.assertFalse(finder.is_relevant(source, "Bussy the Cool Bus", "Windscribe giveaway and contests are fun"))
        self.assertTrue(finder.is_relevant(source, "Windscribe Lifetime Pro Contest", "A new video"))


if __name__ == "__main__":
    unittest.main()
