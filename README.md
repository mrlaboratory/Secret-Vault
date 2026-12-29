# Secret Vault

পাসওয়ার্ড দিয়ে লক করা, এনক্রিপ্ট করা ফাইল ও ফোল্ডারের ভল্ট (Windows 10/11)।

*Password-protected, encrypted file and folder vault for Windows. AES-256-GCM, Argon2id, MIT licensed. It has not had an independent security audit.*

## চালু করা

[Releases](https://github.com/mrlaboratory/Secret-Vault/releases/latest) থেকে `SecretVault.exe` নামিয়ে ডাবল ক্লিক করুন। আলাদা কিছু ইনস্টল করতে হবে না। Exe-তে code signing নেই, তাই Windows "unknown publisher" সতর্কতা দেখাতে পারে।

1. **Create your vault**: ভল্ট কোথায় থাকবে সেটা বাছুন, পাসওয়ার্ড দিন।
2. **Recovery key** দেখালে কাগজে লিখে রাখুন। একবারই দেখানো হয়। এই PC-তে রাখবেন না।
3. **Add files / Add folder** চাপুন, অথবা ফাইল টেনে এনে ছাড়ুন।
   - *Yes*: ভল্টে ঢোকার পর আসল ফাইল স্থায়ীভাবে মুছে যাবে। শুধু এনক্রিপ্ট করা কপি থাকবে।
   - *No*: আসল ফাইল আগের জায়গায় খোলা অবস্থায় থেকে যাবে।
4. কাজ শেষে **Lock now** (Ctrl+L)।

> **পাসওয়ার্ড আর recovery key দুটোই হারালে ফাইল আর কোনোভাবেই ফেরত পাওয়া যাবে না।** কোনো গোপন পথ রাখা হয়নি।

## ব্যবহার

| কাজ | কীভাবে |
|---|---|
| ছবি বা টেক্সট দেখা/এডিট | ডাবল ক্লিক। অ্যাপের ভিতরেই খোলে, ডিস্কে খোলা কপি পড়ে না |
| Word, PDF, ভিডিও ইত্যাদি | ডাবল ক্লিক। অন্য প্রোগ্রামে খোলে, সেভ করলে ভল্টে ঢুকে যায় |
| ভল্ট থেকে বের করা | **Take out** |
| নাম বদল, সরানো, মোছা | রাইট ক্লিক, অথবা F2, Ctrl+X / Ctrl+V, Del |
| পাসওয়ার্ড বদল, নতুন recovery key, অটো-লকের সময় | **Settings** |
| পাসওয়ার্ড ভুলে গেলে | লক স্ক্রিনে **Forgot password**, তারপর recovery key |

কিছুক্ষণ PC ব্যবহার না করলে (শুরুতে ৫ মিনিট), Windows লক হলে বা PC ঘুমালে ভল্ট নিজে লক হয়।

## নিরাপত্তা

- প্রতিটি ফাইল আলাদা চাবিতে **AES-256-GCM** দিয়ে এনক্রিপ্ট করা। ফাইলের নাম ও ফোল্ডারও লুকানো।
- পাসওয়ার্ড থেকে চাবি বানায় **Argon2id**। প্রতিবার অনুমান করতে ২৫৬ MB RAM লাগে, তাই অনুমান করা খুব ধীর।
- কেউ একটি বাইট বদলালেও ধরা পড়ে।
- লক বা আনলক, দুই অবস্থাতেই Windows ভল্টের ফাইল মোছা, বদলানো বা যোগ করা আটকে রাখে।
- অন্য সাধারণ প্রোগ্রাম অ্যাপের মেমরি পড়তে পারে না, আর অ্যাপের উইন্ডো স্ক্রিনশটে আসে না।

### যা কোনো অ্যাপই পুরোপুরি আটকাতে পারে না

- **PC-র অ্যাডমিন বা মালিক** চাইলে মোছার বাধা তুলে ভল্ট মুছতে পারে, ড্রাইভও ফরম্যাট করতে পারে। পড়তে পারবে না, কিন্তু ফাইল হারাবে। **তাই ব্যাকআপ রাখুন।**
- **PC-তে ভাইরাস বা keylogger থাকলে** পাসওয়ার্ড টাইপ করার সময় চুরি হতে পারে।
- অন্য প্রোগ্রামে খোলা ফাইলের একটি সাধারণ কপি লক করা পর্যন্ত PC-তে থাকে।
- SSD-তে মুছে ফেলা আসল ফাইলের অংশ ভিতরে থেকে যেতে পারে।
- দুর্বল পাসওয়ার্ড। চার-পাঁচটি সম্পর্কহীন শব্দ মিলিয়ে লম্বা পাসওয়ার্ড দিন।

### ব্যাকআপ

ভল্ট **লক করে** পুরো ভল্ট ফোল্ডারটি (**Settings > Show vault folder**) পেনড্রাইভ বা অন্য ড্রাইভে কপি করুন। কপিটাও এনক্রিপ্ট করা। FAT32/exFAT পেনড্রাইভে মোছার বাধা কাজ করে না, তবে এনক্রিপশন কাজ করে।

### ভল্ট ফোল্ডার নিজে মুছতে চাইলে

মোছার বাধা আগে তুলতে হবে। `D:\My Secret Vault`-এর জায়গায় নিজের ফোল্ডার দিন:

```powershell
icacls "D:\My Secret Vault" /remove:d "*S-1-1-0"
icacls "D:\My Secret Vault\data" /remove:d "*S-1-1-0"
```

## For developers

```powershell
dotnet run --project tests/SecretVault.Tests -c Release   # engine tests
dotnet publish src/SecretVault.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o publish
```

- `src/SecretVault.Core`: encryption, vault format, delete guard, opened files
- `src/SecretVault.App`: the WPF window. Debug builds leave out the screenshot protection.

## License

[MIT](LICENSE)
