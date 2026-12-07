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

    def test_paid_promo_is_not_mislabeled_as_free_pro(self):
        categories = finder.classify(
            "Windscribe Voucher & Promo Codes",
            "https://windscribe.com/blog/windscribe-promo-codes/",
            "Black Friday Cyber Monday discount. Get Windscribe Pro for $29 per year. Free plan information below.",
        )
        self.assertIn("paid_discount", categories)
        self.assertIn("promo_code", categories)
        self.assertNotIn("free_plan", categories)
        self.assertNotIn("pro_giveaway", categories)
        self.assertEqual(finder.classify_offer_type(categories), "paid_discount_code")

    def test_lifetime_pro_contest_is_a_free_pro_lead(self):
        categories = finder.classify(
            "Windscribe Lifetime Pro Giveaway",
            "https://example.com/giveaway",
            "Win a Windscribe Pro voucher in our contest.",
        )
        self.assertIn("pro_giveaway", categories)
        self.assertIn("lifetime_pro", categories)
        self.assertEqual(finder.classify_offer_type(categories), "free_pro_giveaway")

    def test_lifetime_reference_is_not_a_giveaway(self):
        self.assertEqual(
            finder.classify_offer_type(["lifetime_pro"], "reference"),
            "lifetime_pro_reference",
        )

    def test_only_lifetime_pro_giveaways_are_alertable(self):
        offer = {
            "offer_type": "free_pro_giveaway",
            "category": ["pro_giveaway", "lifetime_pro"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 75,
        }
        self.assertTrue(finder.is_alert_candidate(offer))

    def test_reference_page_is_not_alertable(self):
        offer = {
            "offer_type": "lifetime_pro_reference",
            "category": ["lifetime_pro"],
            "role": "reference",
            "status": "reference_only",
            "source_trust_score": 100,
        }
        self.assertFalse(finder.is_alert_candidate(offer))

    def test_paid_discount_is_not_alertable(self):
        offer = {
            "offer_type": "paid_discount_code",
            "category": ["paid_discount", "promo_code"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 100,
        }
        self.assertFalse(finder.is_alert_candidate(offer))

    def test_expired_lifetime_giveaway_is_not_alertable(self):
        offer = {
            "offer_type": "free_pro_giveaway",
            "category": ["pro_giveaway", "lifetime_pro"],
            "role": "offer",
            "status": "expired_or_ended",
            "source_trust_score": 90,
        }
        self.assertFalse(finder.is_alert_candidate(offer))

    def test_low_trust_lifetime_giveaway_is_not_alertable(self):
        offer = {
            "offer_type": "free_pro_giveaway",
            "category": ["pro_giveaway", "lifetime_pro"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 50,
        }
        self.assertFalse(finder.is_alert_candidate(offer))

    def test_alert_fingerprint_is_stable(self):
        offer = {"id": "abc", "url": "https://example.com/giveaway", "published": "2026-12-01", "expiry_date": "2026-12-31"}
        self.assertEqual(finder.alert_fingerprint(offer), finder.alert_fingerprint(dict(offer)))

    def test_telegram_message_includes_source_and_url(self):
        offer = {
            "title": "Windscribe Lifetime Pro Giveaway",
            "source_trust_score": 75,
            "status": "needs_manual_verification",
            "source_names": ["r/Windscribe"],
            "summary": "Win a Lifetime Pro voucher.",
            "url": "https://reddit.com/r/Windscribe/example",
        }
        message = finder.build_telegram_message(offer)
        self.assertIn("r/Windscribe", message)
        self.assertIn("https://reddit.com/r/Windscribe/example", message)
        self.assertIn("75/100", message)


if __name__ == "__main__":
    unittest.main()
