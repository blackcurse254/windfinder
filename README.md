# Windscribe Pro Finder

ابزار پایش پیشنهادهای عمومی Windscribe شامل Giveaway، مسابقه، کدهای تخفیف، پاداش Referral و اطلاعات طرح رایگان.

## حریم خصوصی و محدوده عملکرد
این ابزار فقط صفحات عمومی HTTPS و RSS تعریف‌شده در sources.json را می‌خواند. اطلاعات ورود، ایمیل و رمز عبور حساب‌ها را جمع‌آوری یا منتشر نمی‌کند؛ وارد حساب نمی‌شود، کدها را Redeem نمی‌کند و هیچ فرمی ارسال نمی‌کند. مطالب انجمن فقط سرنخ هستند و باید دستی راستی‌آزمایی شوند.

## نصب و اجرا
```bash
python -m pip install -r requirements.txt
python finder.py
```

## اجرای خودکار روزانه در GitHub
Workflow روزانه نتایج را به‌روزرسانی می‌کند. در Settings → Actions → General، گزینه Workflow permissions را روی Read and write permissions قرار بده. از تب Actions هم می‌توانی اسکن را دستی اجرا کنی.

## منابع اولیه
- [طرح رایگان رسمی](https://windscribe.com/features/use-for-free)
- [برنامه Referral رسمی](https://windscribe.com/refer-a-friend)
- [صفحه کدهای تخفیف](https://windscribe.com/blog/windscribe-promo-codes/)
- [انجمن Windscribe](https://www.reddit.com/r/Windscribe/)

## معنی وضعیت‌ها
- active_until_date: تاریخ انقضای صریح و آینده پیدا شده؛ شرایط را در منبع تأیید کن.
- needs_manual_verification: مطلب مرتبط است، اما فعال بودن پیشنهاد قطعی نیست.
- stale_needs_review: پست عمومی بیش از ۹۰ روز قدمت دارد.
- expired_or_ended: منبع می‌گوید پیشنهاد پایان یافته یا تاریخ انقضایش گذشته است.

برای افزودن منابع، sources.json را ویرایش کن. فقط صفحات عمومی HTTPS یا RSS را اضافه کن؛ صفحات ورود یا منابع حاوی اطلاعات حساب را اضافه نکن.
