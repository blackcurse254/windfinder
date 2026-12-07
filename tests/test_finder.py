import json
import unittest
from pathlib import Path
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
            "provider": "Windscribe",
            "title": "Windscribe Lifetime Pro giveaway",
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

    def test_parse_discord_channel_ids(self):
        self.assertEqual(
            finder.parse_discord_channel_ids("123, 456;123"),
            ["123", "456"],
        )

    def test_parse_discord_channel_ids_rejects_non_numeric_values(self):
        with self.assertRaises(ValueError):
            finder.parse_discord_channel_ids("123,not-a-channel")

    def test_x_post_becomes_public_offer_item(self):
        source = {
            "name": "X public search",
            "source_kind": "x_api",
            "role": "offer",
            "trust_score": 75,
            "match_any": ["windscribe", "giveaway", "lifetime pro"],
            "source_page": "https://x.com/search?q=windscribe",
        }
        post = {
            "id": "123456",
            "author_id": "42",
            "created_at": "2026-12-07T01:00:00Z",
            "text": "Windscribe Lifetime Pro giveaway: win a free Pro voucher",
        }
        item = finder.x_post_to_item(post, {"42": {"username": "example_user"}}, source)
        self.assertIsNotNone(item)
        self.assertEqual(item["url"], "https://x.com/example_user/status/123456")
        self.assertEqual(item["source_kind"], "x_api")

    def test_discord_public_channel_message_becomes_item(self):
        source = {
            "name": "Discord configured public channels",
            "source_kind": "discord_api",
            "role": "offer",
            "trust_score": 80,
            "match_any": ["windscribe", "giveaway", "lifetime pro"],
        }
        channel = {"id": "200", "guild_id": "100", "type": 0, "name": "giveaways"}
        message = {
            "id": "300",
            "channel_id": "200",
            "timestamp": "2026-12-07T01:00:00Z",
            "content": "Windscribe Lifetime Pro giveaway: win a free Pro voucher",
        }
        item = finder.discord_message_to_item(message, channel, source)
        self.assertIsNotNone(item)
        self.assertEqual(item["url"], "https://discord.com/channels/100/200/300")
        self.assertEqual(item["source_kind"], "discord_api")

    def test_discord_private_thread_is_not_scanned(self):
        source = {
            "name": "Discord configured public channels",
            "source_kind": "discord_api",
            "role": "offer",
            "trust_score": 80,
            "match_any": ["windscribe", "giveaway"],
        }
        channel = {"id": "200", "guild_id": "100", "type": 12, "name": "private-thread"}
        message = {"id": "300", "content": "Windscribe giveaway"}
        self.assertIsNone(finder.discord_message_to_item(message, channel, source))

    def test_social_item_redacts_email_addresses(self):
        source = {
            "name": "X public search",
            "source_kind": "x_api",
            "role": "offer",
            "trust_score": 75,
            "match_any": ["windscribe", "giveaway"],
        }
        item = finder.social_item(
            source,
            "Windscribe giveaway contact person@example.com",
            "Windscribe giveaway contact person@example.com",
            "https://x.com/example/status/1",
            "2026-12-07T01:00:00Z",
            "https://x.com/search",
        )
        self.assertIsNotNone(item)
        self.assertNotIn("person@example.com", item["title"])
        self.assertIn("[email redacted]", item["text"])

    def test_giveaway_signal_can_appear_after_first_sentence(self):
        categories = finder.classify(
            "Windscribe community update",
            "https://x.com/example/status/1",
            "A community update. Later in the post: enter our Lifetime Pro giveaway contest.",
        )
        self.assertIn("pro_giveaway", categories)
        self.assertIn("lifetime_pro", categories)

    def test_free_source_configuration_has_no_paid_or_server_bot_api(self):
        config = json.loads(Path("sources.json").read_text(encoding="utf-8"))
        source_types = {source.get("type") for source in config["sources"]}
        self.assertNotIn("x_api", source_types)
        self.assertNotIn("discord_api", source_types)
        names = {source["name"] for source in config["sources"]}
        self.assertIn("Reddit global Windscribe Pro access search", names)
        self.assertIn("r/VPN Windscribe Pro access search", names)
        self.assertIn("Google News Windscribe Pro access search", names)

    def test_free_pro_trial_is_classified_as_public_pro_opportunity(self):
        categories = finder.classify(
            "Windscribe Pro account: free 7-day trial",
            "https://example.com/windscribe-pro-trial",
            "Get a free trial of a Windscribe Pro subscription.",
        )
        self.assertIn("free_pro_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_pro_opportunity",
        )

    def test_free_pro_voucher_is_classified_as_public_pro_opportunity(self):
        categories = finder.classify(
            "Windscribe Pro voucher and free upgrade",
            "https://example.com/windscribe-pro-voucher",
            "Redeem this free Pro voucher for a Windscribe Pro upgrade.",
        )
        self.assertIn("free_pro_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_pro_opportunity",
        )

    def test_referral_that_rewards_pro_is_classified_separately(self):
        categories = finder.classify(
            "Windscribe Refer a Friend",
            "https://windscribe.com/referafriend",
            "If your friend upgrades to Pro, you get Pro for free.",
        )
        self.assertIn("referral_reward", categories)
        self.assertIn("pro_referral_reward", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_pro_referral",
        )

    def test_any_credible_free_pro_opportunity_is_alertable(self):
        offer = {
            "provider": "Windscribe",
            "offer_type": "free_pro_opportunity",
            "category": ["free_pro_access"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 75,
        }
        self.assertTrue(finder.is_alert_candidate(offer))

    def test_pro_referral_reward_is_alertable(self):
        offer = {
            "provider": "Windscribe",
            "offer_type": "free_pro_referral",
            "category": ["referral_reward", "pro_referral_reward"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 90,
        }
        self.assertTrue(finder.is_alert_candidate(offer))

    def test_shared_or_leaked_account_posts_are_rejected(self):
        self.assertTrue(
            finder.contains_credentials(
                "Windscribe Pro shared account login details available"
            )
        )
        self.assertTrue(
            finder.contains_credentials(
                "Leaked Windscribe Pro accounts posted here"
            )
        )

    def test_explicit_username_and_password_are_rejected(self):
        self.assertTrue(
            finder.contains_credentials(
                "Windscribe Pro username: test@example.com password: example123"
            )
        )

    def test_telegram_alert_is_not_giveaway_only(self):
        message = finder.build_telegram_message({
            "offer_type": "free_pro_opportunity",
            "title": "Windscribe Pro free trial",
            "source_trust_score": 90,
            "status": "needs_manual_verification",
            "source_name": "Public source",
            "url": "https://example.com/pro-trial",
        })
        self.assertIn("VPN PREMIUM ACCESS OPPORTUNITY", message)
        self.assertIn("سرویس: Windscribe", message)
        self.assertIn("free trial", message)
        self.assertIn("Redeem خودکار انجام نمی‌شود", message)

    def test_recent_public_pro_offer_sources_are_configured(self):
        config = json.loads(Path("sources.json").read_text(encoding="utf-8"))
        names = {source["name"] for source in config["sources"]}
        self.assertIn("Reddit recent-month Windscribe Pro access search", names)
        self.assertIn("Google News recent-week Windscribe Pro access search", names)

    def test_proton_vpn_plus_free_trial_is_classified_as_premium_offer(self):
        categories = finder.classify(
            "Proton VPN Plus free trial for three months",
            "https://example.com/proton-plus-trial",
            "Get a free trial of Proton VPN Plus for three months.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertEqual(finder.detect_provider("Proton VPN Plus"), "Proton VPN")
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_premium_opportunity",
        )

    def test_privado_premium_giveaway_is_classified(self):
        categories = finder.classify(
            "PrivadoVPN Premium giveaway",
            "https://example.com/privado-premium",
            "Win a free one-year PrivadoVPN Premium subscription.",
        )
        self.assertIn("premium_giveaway", categories)
        self.assertIn("free_premium_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_premium_giveaway",
        )

    def test_hide_me_premium_voucher_is_classified(self):
        categories = finder.classify(
            "hide.me Premium voucher",
            "https://example.com/hideme-voucher",
            "Redeem this voucher for hide.me Premium access at no cost.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_premium_opportunity",
        )

    def test_tunnelbear_unlimited_free_trial_is_classified(self):
        categories = finder.classify(
            "TunnelBear Unlimited free trial",
            "https://example.com/tunnelbear-trial",
            "Get a free trial of TunnelBear Unlimited.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_premium_opportunity",
        )

    def test_official_free_plan_is_not_misclassified_as_free_premium(self):
        categories = finder.classify(
            "Proton VPN Free plan",
            "https://protonvpn.com/free-vpn",
            "The free plan has unlimited data. Proton VPN Plus adds premium streaming features.",
            "Proton VPN",
        )
        self.assertIn("free_plan", categories)
        self.assertNotIn("free_premium_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "reference"),
            "free_plan_reference",
        )

    def test_multi_provider_free_premium_offer_is_alertable(self):
        offer = {
            "provider": "Proton VPN",
            "offer_type": "free_premium_opportunity",
            "category": ["free_premium_access"],
            "role": "offer",
            "status": "needs_manual_verification",
            "source_trust_score": 75,
        }
        self.assertTrue(finder.is_alert_candidate(offer))

    def test_same_code_from_different_vpn_providers_does_not_merge(self):
        windscribe_key = finder.dedupe_key("VPN offer", ["FREEMONTH"], ["promo_code"], "Windscribe")
        proton_key = finder.dedupe_key("VPN offer", ["FREEMONTH"], ["promo_code"], "Proton VPN")
        self.assertNotEqual(windscribe_key, proton_key)

    def test_telegram_alert_names_provider(self):
        message = finder.build_telegram_message({
            "provider": "Proton VPN",
            "offer_type": "free_premium_opportunity",
            "title": "Proton VPN Plus free trial",
            "source_trust_score": 90,
            "status": "needs_manual_verification",
            "source_name": "Official source",
            "url": "https://example.com/proton-trial",
        })
        self.assertIn("سرویس: Proton VPN", message)
        self.assertIn("پیشنهاد دسترسی رایگان Premium", message)

    def test_all_supported_vpn_provider_sources_are_configured(self):
        config = json.loads(Path("sources.json").read_text(encoding="utf-8"))
        providers = {source.get("provider") for source in config["sources"]}
        self.assertTrue({"Windscribe", "Proton VPN", "PrivadoVPN", "hide.me", "TunnelBear", "NordVPN", "Surfshark", "CyberGhost", "ExpressVPN", "RobinGood VPN"}.issubset(providers))
        source_names = {source["name"] for source in config["sources"]}
        self.assertIn("Reddit Proton VPN premium offer search", source_names)
        self.assertIn("Google News PrivadoVPN premium offer search", source_names)
        self.assertIn("Reddit hide.me premium offer search", source_names)
        self.assertIn("Google News TunnelBear premium offer search", source_names)

    def test_paid_premium_coupon_is_not_misclassified_as_free(self):
        categories = finder.classify(
            "Proton VPN Plus coupon code",
            "https://example.com/proton-plus-coupon",
            "Use promo code SAVE20 to get a 20% discount on Proton VPN Plus.",
        )
        self.assertIn("promo_code", categories)
        self.assertIn("paid_discount", categories)
        self.assertNotIn("free_premium_access", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "paid_discount_code",
        )

    def test_nordvpn_full_access_free_trial_is_classified(self):
        categories = finder.classify(
            "Does NordVPN have a free trial?",
            "https://support.nordvpn.com/free-trial",
            "NordVPN offers a free 7-day VPN trial with full access to every feature.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertEqual(finder.detect_provider("NordVPN free trial"), "NordVPN")

    def test_surfshark_free_trial_is_classified(self):
        categories = finder.classify(
            "Does Surfshark offer a free trial?",
            "https://support.surfshark.com/free-trial",
            "Surfshark offers a 7-day free trial for new users.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertEqual(finder.detect_provider("Surfshark free trial"), "Surfshark")

    def test_trial_duration_is_extracted_from_common_phrasings(self):
        self.assertEqual(finder.parse_trial_days("7-day free trial"), 7)
        self.assertEqual(finder.parse_trial_days("free 7-day VPN trial"), 7)
        self.assertEqual(finder.parse_trial_days("free trial for 14 days"), 14)
        self.assertIsNone(finder.parse_trial_days("free trial, duration not stated"))

    def test_offer_records_payment_and_auto_renew_trial_warnings(self):
        offer = finder.offer_from({
            "title": "NordVPN free 7-day trial",
            "text": "Start a free 7-day trial. A credit card or PayPal is required. Your plan will begin automatically and you will be charged if you do not cancel.",
            "url": "https://support.nordvpn.com/free-trial",
            "source_url": "https://support.nordvpn.com/free-trial",
            "source_name": "NordVPN official trial",
            "source_kind": "official_page",
            "provider": "NordVPN",
            "role": "offer",
            "trust_score": 100,
        }, "2026-12-07T00:00:00+00:00")
        self.assertEqual(offer["trial_days"], 7)
        self.assertTrue(offer["trial_requires_payment_method"])
        self.assertTrue(offer["trial_auto_renews"])

    def test_telegram_message_warns_about_trial_billing(self):
        message = finder.build_telegram_message({
            "provider": "Surfshark",
            "offer_type": "free_premium_opportunity",
            "title": "Surfshark 7-day free trial",
            "source_trust_score": 100,
            "status": "needs_manual_verification",
            "source_name": "Official source",
            "url": "https://example.com/surfshark-trial",
            "trial_days": 7,
            "trial_requires_payment_method": True,
            "trial_auto_renews": True,
        })
        self.assertIn("مدت دوره آزمایشی: 7 روز", message)
        self.assertIn("کارت بانکی یا PayPal", message)
        self.assertIn("اشتراک به‌صورت خودکار پولی می‌شود", message)

    def test_nordvpn_and_surfshark_sources_are_configured(self):
        config = json.loads(Path("sources.json").read_text(encoding="utf-8"))
        providers = {source.get("provider") for source in config["sources"]}
        self.assertTrue({"NordVPN", "Surfshark"}.issubset(providers))
        names = {source["name"] for source in config["sources"]}
        self.assertIn("NordVPN official 7-day free trial terms", names)
        self.assertIn("Surfshark official 7-day free trial terms", names)

    def test_surfshark_trial_is_not_mislabeled_as_referral(self):
        categories = finder.classify(
            "Does Surfshark offer a free trial?",
            "https://support.surfshark.com/free-trial",
            "Surfshark offers a 7-day free trial. The trial requires a payment method and renews automatically.",
        )
        self.assertIn("free_premium_access", categories)
        self.assertNotIn("premium_referral_reward", categories)
        self.assertEqual(
            finder.classify_offer_type(categories, "offer"),
            "free_premium_opportunity",
        )

    def test_alert_fingerprint_is_stable_when_feed_published_date_changes(self):
        first = {
            "id": "same-offer",
            "url": "https://example.com/free-trial",
            "published": "2026-12-01T10:00:00Z",
        }
        later = {
            "id": "same-offer",
            "url": "https://example.com/free-trial",
            "published": "2026-12-02T10:00:00Z",
        }
        self.assertEqual(
            finder.alert_fingerprint(first),
            finder.alert_fingerprint(later),
        )

    def test_cyberghost_free_trial_and_platform_durations(self):
        title = "CyberGhost VPN Free Trial"
        text = (
            "Start a 24-hour desktop trial. Get a 3-day trial for Android "
            "and a 7-day trial for iOS. Payment method needed for mobile. "
            "Windows and macOS users don't need payment details. "
            "Cancel the mobile trial before it ends if you don't want the subscription to continue."
        )
        categories = finder.classify(title, "https://www.cyberghostvpn.com/vpn-free-trial", text, "CyberGhost")
        self.assertIn("free_premium_access", categories)
        self.assertEqual(finder.detect_provider(title), "CyberGhost")
        self.assertEqual(finder.parse_trial_days(text), 3)
        self.assertEqual(finder.parse_trial_hours(text), 24)
        self.assertEqual(
            finder.parse_trial_duration_summary(text),
            ["24 hours (desktop)", "3 days (android)", "7 days (ios)"],
        )
        offer = finder.offer_from({
            "title": title,
            "text": text,
            "url": "https://www.cyberghostvpn.com/vpn-free-trial",
            "source_url": "https://www.cyberghostvpn.com/vpn-free-trial",
            "source_name": "CyberGhost official trial",
            "source_kind": "official_page",
            "provider": "CyberGhost",
            "role": "offer",
            "trust_score": 100,
        }, "2026-12-07T00:00:00+00:00")
        self.assertTrue(offer["trial_requires_payment_method"])
        self.assertTrue(offer["trial_auto_renews"])
        self.assertIn("فقط برای دوره آزمایشی موبایل", offer["trial_payment_note"])
        self.assertEqual(len(offer["trial_durations"]), 3)

    def test_expressvpn_3_day_trial_and_last_day_billing(self):
        title = "ExpressVPN 3-day free trial"
        text = (
            "The 3-day free trial is available on iOS and Android. "
            "You will be charged on the last day of your free trial."
        )
        categories = finder.classify(title, "https://www.expressvpn.com/features", text, "ExpressVPN")
        self.assertIn("free_premium_access", categories)
        self.assertEqual(finder.detect_provider(title), "ExpressVPN")
        self.assertEqual(finder.parse_trial_days(text), 3)
        offer = finder.offer_from({
            "title": title,
            "text": text,
            "url": "https://www.expressvpn.com/features",
            "source_url": "https://www.expressvpn.com/features",
            "source_name": "ExpressVPN official trial",
            "source_kind": "official_page",
            "provider": "ExpressVPN",
            "role": "offer",
            "trust_score": 100,
        }, "2026-12-07T00:00:00+00:00")
        self.assertTrue(offer["trial_auto_renews"])
        self.assertFalse(offer["trial_requires_payment_method"])

    def test_telegram_public_preview_parser_extracts_post_links_and_provider(self):
        source = {
            "name": "Telegram Chollometro public VPN offers",
            "url": "https://t.me/s/chollometro",
            "provider": "multiple",
            "role": "offer",
            "source_kind": "telegram_public_channel",
            "trust_score": 75,
            "match_all": ["vpn"],
            "match_any": ["gratis", "free", "trial"],
        }
        html = """
        <div class="tgme_widget_message_wrap">
          <div class="tgme_widget_message" data-post="chollometro/70496">
            <div class="tgme_widget_message_text">
              3 Meses GRATIS de Proton Unlimited / Proton VPN
              <a href="https://chollo.to/7k6nd">deal</a>
            </div>
            <a class="tgme_widget_message_date" href="https://t.me/chollometro/70496">
              <time datetime="2026-12-07T10:00:00+00:00"></time>
            </a>
          </div>
        </div>
        """
        items = finder.telegram_public_items(source, html, "chollometro")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://t.me/chollometro/70496")
        self.assertIn("https://chollo.to/7k6nd", items[0]["text"])
        self.assertEqual(items[0]["published"], "2026-12-07T10:00:00+00:00")
        offer = finder.offer_from(items[0], "2026-12-07T10:01:00+00:00")
        self.assertEqual(offer["provider"], "Proton VPN")
        self.assertEqual(offer["offer_type"], "free_premium_opportunity")

    def test_telegram_public_parser_rejects_proxy_configuration_posts(self):
        source = {
            "name": "Telegram public source",
            "url": "https://t.me/s/examplechannel",
            "provider": "multiple",
            "role": "offer",
            "source_kind": "telegram_public_channel",
            "trust_score": 75,
            "match_any": ["vpn", "free"],
        }
        html = """
        <div class="tgme_widget_message_wrap">
          <div class="tgme_widget_message" data-post="examplechannel/1">
            <div class="tgme_widget_message_text">
              Free VPN config Server: 192.0.2.1 Port: 443 Secret: abc123
              vless://12345678-1234-1234-1234-123456789012@example.com:443
            </div>
          </div>
        </div>
        """
        self.assertEqual(finder.telegram_public_items(source, html, "examplechannel"), [])

    def test_telegram_public_source_requires_public_preview_url(self):
        self.assertEqual(
            finder.telegram_channel_username("https://t.me/s/chollometro"),
            "chollometro",
        )
        with self.assertRaises(ValueError):
            finder.telegram_channel_username("https://t.me/chollometro")
        with self.assertRaises(ValueError):
            finder.telegram_channel_username("https://example.com/s/chollometro")

    def test_new_provider_and_telegram_sources_are_configured(self):
        config = json.loads(Path("sources.json").read_text(encoding="utf-8"))
        sources = {source["name"]: source for source in config["sources"]}
        self.assertIn("CyberGhost official free trial options", sources)
        self.assertIn("ExpressVPN official free trial details", sources)
        self.assertEqual(sources["Telegram Chollometro public VPN offers"]["type"], "telegram_public")
        self.assertEqual(sources["Telegram RobinGood VPN public offers"]["type"], "telegram_public")
        self.assertEqual(sources["Telegram CyberGhost community channel (unverified)"]["trust_score"], 60)

    def test_trial_duration_summary_ignores_money_back_guarantee(self):
        self.assertEqual(
            finder.parse_trial_duration_summary(
                "The 3-day free trial is available. Get a 30-day money-back guarantee."
            ),
            ["3 days"],
        )

    def test_trial_billing_requirements_must_be_near_trial_text(self):
        distant_payment_text = (
            "A free trial is available for new users. "
            + ("General product information. " * 20)
            + "Payment methods include credit cards and PayPal."
        )
        self.assertFalse(
            finder.trial_requirement_mentioned(
                distant_payment_text,
                ("credit card", "paypal"),
            )
        )
        self.assertTrue(
            finder.trial_requirement_mentioned(
                "Free trial available. A credit card is required to activate it.",
                ("credit card",),
            )
        )

    def test_reference_page_does_not_inherit_free_trial_billing_flags(self):
        offer = finder.offer_from({
            "title": "ExpressVPN money-back guarantee",
            "text": "ExpressVPN has a 30-day money-back guarantee. Its mobile app also has a 3-day free trial. Payment options include credit cards and PayPal.",
            "url": "https://www.expressvpn.com/features/money-back-guarantee",
            "source_url": "https://www.expressvpn.com/features/money-back-guarantee",
            "source_name": "ExpressVPN guarantee reference",
            "source_kind": "official_page",
            "provider": "ExpressVPN",
            "role": "reference",
            "trust_score": 100,
        }, "2026-12-07T00:00:00+00:00")
        self.assertIsNone(offer["trial_days"])
        self.assertEqual(offer["trial_durations"], [])
        self.assertFalse(offer["trial_requires_payment_method"])
        self.assertFalse(offer["trial_auto_renews"])

    def test_merge_same_page_refreshes_trial_metadata(self):
        existing = {
            "id": "trial",
            "url": "https://example.com/trial",
            "source_urls": ["https://example.com/trial"],
            "source_names": ["Official page"],
            "providers": ["CyberGhost"],
            "provider": "CyberGhost",
            "category": ["free_premium_access"],
            "codes": [],
            "source_trust_score": 100,
            "offer_type": "free_premium_opportunity",
            "trial_days": 3,
            "trial_hours": 24,
            "trial_durations": ["24 hours (desktop)", "24 hours (windows)"],
            "trial_requires_payment_method": True,
            "trial_auto_renews": True,
            "status": "needs_manual_verification",
            "expiry_date": None,
            "published": None,
            "last_checked_utc": "2026-12-06T00:00:00+00:00",
            "last_seen_utc": "2026-12-06T00:00:00+00:00",
            "first_seen_utc": "2026-12-06T00:00:00+00:00",
        }
        incoming = {
            "id": "trial",
            "url": "https://example.com/trial",
            "source_urls": ["https://example.com/trial"],
            "source_names": ["Official page"],
            "providers": ["CyberGhost"],
            "provider": "CyberGhost",
            "category": ["free_premium_access"],
            "codes": [],
            "source_trust_score": 100,
            "offer_type": "free_premium_opportunity",
            "trial_days": 3,
            "trial_hours": 24,
            "trial_durations": ["24 hours (desktop)", "3 days (android)", "7 days (ios)"],
            "trial_requires_payment_method": True,
            "trial_auto_renews": True,
            "status": "needs_manual_verification",
            "expiry_date": None,
            "published": None,
            "last_checked_utc": "2026-12-07T00:00:00+00:00",
            "last_seen_utc": "2026-12-07T00:00:00+00:00",
            "first_seen_utc": "2026-12-07T00:00:00+00:00",
        }
        merged = finder.merge_offer(existing, incoming)
        self.assertEqual(
            merged["trial_durations"],
            ["24 hours (desktop)", "3 days (android)", "7 days (ios)"],
        )

    def test_trial_duration_summary_associates_preceding_android_platform(self):
        self.assertEqual(
            finder.parse_trial_duration_summary(
                "Android (Google Play) trial: A separate 3-day free trial is available."
            ),
            ["3 days (android)"],
        )

    def test_telegram_alert_explains_mobile_only_payment_requirement(self):
        message = finder.build_telegram_message({
            "provider": "CyberGhost",
            "offer_type": "free_premium_opportunity",
            "title": "CyberGhost VPN Free Trial",
            "source_trust_score": 100,
            "status": "needs_manual_verification",
            "source_name": "CyberGhost official page",
            "url": "https://www.cyberghostvpn.com/vpn-free-trial",
            "trial_payment_note": "روش پرداخت فقط برای دوره آزمایشی موبایل (Android/iOS) لازم است؛ نسخه دسکتاپ بدون کارت شروع می‌شود.",
            "trial_requires_payment_method": True,
        })
        self.assertIn("فقط برای دوره آزمایشی موبایل", message)
        self.assertNotIn("شروع دوره به کارت بانکی یا PayPal نیاز دارد", message)


if __name__ == "__main__":
    unittest.main()
