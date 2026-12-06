# huntkit

أداة واحدة تشغّل فحص بج باونتي حقيقي على أي نطاق، من الترمكس على الموبايل، وتطلع تقرير عربي كامل
وتفتحه في المتصفح، وكل نتيجة فيها لينك يوديك على الصفحة نفسها.

مش سكريبت تجميع أوامر. ده بايبلاين كامل: استطلاع، أصول حية، بورتات، زحف، مسارات، تحليل جافاسكريبت،
فحوصات بايثون مكتوبة جوه الأداة، وأدوات خارجية لو متثبتة (nuclei / ffuf / nmap / subfinder / katana /
sqlmap / dalfox)، وفي الآخر تقرير HTML ومعه `findings.json`.

```
huntkit run --target example.com
```

---

## التثبيت (Termux)

```sh
pkg install -y git python
git clone https://github.com/moazmmu988-wq/huntkit.git ~/huntkit
sh ~/huntkit/install.sh
```

بعد كده الأمر `huntkit` شغال من أي مكان.

## أول فحص

```sh
huntkit init --handle your-handle          # الهاندل بتاعك، بيتحط في كل ريكوست
huntkit scope add example.com --program "HackerOne - Example"
huntkit run --target example.com
```

التقرير بيتفتح لوحده. لو ما فتحش، الأداة بتشغّل سيرفر محلي وتطبعلك رابط تفتحه من المتصفح:

```
Report: ~/.huntkit/runs/20261206-080122-example_com/report.html
If nothing opened, tap this: http://127.0.0.1:8765/report.html
```

أوامر بعد الفحص:

```sh
huntkit findings                      # كل النتائج بالأرقام
huntkit findings --severity high,critical
huntkit open HK-9EE24                 # يفتح الصفحة المصابة في المتصفح
huntkit report                        # يعيد بناء التقرير ويفتحه
huntkit serve                         # سيرفر محلي للتقرير، huntkit stop يقفله
```

## الاسكوب: بوابة أمان، مش نصيحة

- لازم تضيف الهدف بـ `huntkit scope add` قبل أي فحص. الاسكوب الفاضي = مفيش فحص.
- الدومين بيشمل كل السب-دومينات. تحب نطاق واحد بس؟ `scope add host.example.com`.
- كل ريكوست (بايثون أو أداة خارجية) بيتفحص ضد الاسكوب قبل ما يخرج من الموبايل.
- عناوين الشبكة الداخلية واللووب باك مرفوضة افتراضياً، إلا لو أضفتها بـ `--allow-private`
  (للتطبيق اللي انت بتطوره انت بس).
- أي محاولة بره الاسكوب بتتسجل في `blocked.log` وبتظهر في التقرير تحت "محاولات اترفضت".
- كل ريكوست فيه `User-Agent` باسم الأداة + هاندلك، وهيدر `X-Researcher` باسمك.

مفيش stealth ولا evasion ولا anti-detection في الأداة، وده مقصود: الفحص اللي محتاج يتخبى
مش فحص بج باونتي.

## إيه اللي بيشتغل

| المرحلة | بايثون بس | لو الأداة متثبتة |
|---|---|---|
| سب-دومينات | certspotter + crt.sh + DNS وردلست | subfinder |
| أصول حية | GET على https و http | httpx |
| بورتات | سوكيت على ~25 بورت | naabu أو nmap |
| زحف | crawler بسيط | katana |
| مسارات | وردلست 60 مسار | ffuf |
| جافاسكريبت | endpoints + مفاتيح مسرّبة | — |
| ثغرات | 13 مجموعة فحص بايثون | nuclei (+ sqlmap / dalfox اختياري) |

فحوصات البايثون: هيدرز أمان، clickjacking، HSTS، شهادة TLS وصلاحيتها، فلاجز الكوكيز، CORS،
HTTP بدون HTTPS، methods خطرة، ملفات مكشوفة (.git، .env، دامب، نسخ احتياطية، actuator، phpinfo)،
directory listing، robots/sitemap، أسرار في JS، open redirect، انعكاس مدخلات (XSS محتمل)،
وأخطاء SQL من علامة تنصيص واحدة.

`huntkit tools` بيقولك إيه المتثبت وإيه أمر تثبيت الناقص. الأداة الناقصة بتتخطى وبتتكتب في التقرير
كـ "متخطى" مع أمر تثبيتها. مفيش نتيجة بتتلفّق.

## الصدق عن الأداء

- على الموبايل: الفحص السريع لنطاق واحد بياخد ثواني لو الأدوات مش متثبتة، ودقايق لو nuclei شغال
  على أصول كتير. 6 جيجا رام كفاية، بس أندرويد بيقتل العمليات الطويلة: شغّلها جوه `tmux` وخلّي
  الشاشة شغالة أو استخدم wakelock.
- ffuf و nuclei على الموبايل بطيئين مقارنة بسيرفر. نفس الفحص على VPS صغير أسرع بمرات،
  وبيقدر يشتغل 24 ساعة من غير ما تقلق من البطارية.
- الزحف والفحص العميق (`--profile full`) على نطاق كبير ممكن ياخد وقت. ابدأ بـ `quick`.

## أوامر مفيدة

```sh
huntkit doctor                                  # يفحص البيئة والأدوات
huntkit run --target example.com --profile full  # فحص أوسع
huntkit run --target example.com --ports 80,443,8080,22
huntkit run --all                                # كل حاجة في الاسكوب
huntkit run --target example.com --sqlmap        # sqlmap على الروابط اللي فيها باراميترز
huntkit run --target example.com --xss-deep      # dalfox على نفس الروابط
huntkit run --target example.com --dry-run       # يقولك هيعمل إيه، ومش بيبعت حاجة
```

## فين البيانات

```
~/.huntkit/config.json      الهاندل والإعدادات
~/.huntkit/scope.json       الاسكوب
~/.huntkit/runs/<run-id>/   report.html, findings.json, run.json, logs/, blocked.log
```

`HUNTKIT_HOME` بيغيّر مكان الفولدر لو حبيت.

## قبل ما تبعت أي تقرير

- النتائج المكتوب عليها "محتاج تأكيد يدوي" مش جاهزة للإرسال. شغّل أمر التأكيد اللي في الكارت.
- راجع النتيجة العالية بنفسك، واكتب خطوات إعادة وتأثير.
- التقرير ده مساعد، مش تقرير جاهز للإرسال زي ما هو.

## الترخيص والاستخدام

استخدمها على نطاقات مسموح لك بيها في برنامج بج باونتي أو ملكك انت بس. الاسكوب في الأداة
حماية ليك من الغلط، مش تصريح. المسؤولية عليك.
