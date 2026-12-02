# CHARVI Master Admin + Gemini Cloud

## Render Environment Variables

- `ADMIN_USERNAME`: প্রথম Owner username (default `owner`)
- `ADMIN_PASSWORD`: প্রথম Owner password; অন্তত 12 অক্ষর দিন
- `APP_SECRET`: স্থায়ী random secret; একবার সেট করার পর পরিবর্তন করবেন না, না হলে পুরোনো activation code/device token আর যাচাই হবে না
- `GEMINI_API_KEY`: Gemini API key
- `GEMINI_MODEL`: default `gemini-2.5-flash`
- `DB_PATH`: Render persistent disk path, default `/var/data/charvi.db`
- `CORS_ORIGINS`: Activation Website-এর নির্দিষ্ট origin; একাধিক হলে comma-separated

Render-এ persistent disk `/var/data`-এ mount থাকতে হবে। প্রথম চালুতে `ADMIN_USERNAME` এবং `ADMIN_PASSWORD` দিয়ে Owner account তৈরি হবে। আগে থেকে Admin database থাকলে environment password পরিবর্তন করলে পুরোনো Owner password স্বয়ংক্রিয়ভাবে বদলাবে না।

## Admin workflow

1. `/` খুলে Owner username/password দিয়ে login করুন।
2. `Password তৈরি` থেকে এক বা একাধিক one-time code তৈরি করুন। Code তৈরি হওয়ার পর একবারই দেখা যায়; সঙ্গে সঙ্গে নিরাপদে কপি করুন।
3. প্রথম successful activation-এ code একটি device-এর সঙ্গে bind হবে। অন্য device-এ reuse করলে `409` হবে। মেয়াদ নেই; Admin চাইলে revoke করতে পারেন।
4. Owner `Admins` থেকে একাধিক Admin account তৈরি/বন্ধ করতে পারবেন। নতুন Admin password অন্তত 12 অক্ষরের হতে হবে।
5. `Devices` থেকে block/unblock/remove/admin reset করা যায়। Admin reset device token ও cloud memory মুছে দেয় এবং ওই device-এর ব্যবহৃত non-revoked activation code আবার unused করে দেয়।

## Security notes

- Activation code ও device token database-এ hash হিসেবে রাখা হয়; raw activation code শুধু generate করার সময় ফেরত আসে।
- Admin session token browser `sessionStorage`-এ থাকে এবং 12 ঘণ্টায় expire হয়।
- Device binding Android app-এর installation identity-র উপর নির্ভর করে। App data clear/reinstall বা factory reset-এর ক্ষেত্রে Android identity আচরণ ডিভাইস/OS অনুযায়ী বদলাতে পারে; এমন ক্ষেত্রে Owner reset ব্যবহার করুন।
- `CORS_ORIGINS`-এ deploy করা Activation Website-এর সঠিক origin দিন; wildcard production-এ ব্যবহার না করাই ভালো।
- `APP_SECRET` ও database backup নিরাপদে রাখুন।
- Cloud memory save merge করে duplicate item বাদ দেয়; এটি full conflict-resolution বা end-to-end encryption নয়।
