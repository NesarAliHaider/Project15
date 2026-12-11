ঢাকা বিশ্ববিদ্যালয়, কম্পিউটার বিজ্ঞান ও প্রকৌশল বিভাগ। PMICS, CSE-810। প্রকল্প দল: মোহাম্মদ শাহরিয়ার হাসান ও এস. এম. নেসার হায়দার।

## সমস্যা ও প্রস্তাবিত অবদান

একটি Windows alert সঠিক program-এর নাম মিলিয়েও ভুল event ধরতে পারে। আবার কোনো rule লক্ষ্য event ধরলেও নিয়মিত maintenance-এর সময় অপ্রয়োজনীয় alert দিতে পারে। PurpleLoop দলের নিজের লেখা আচরণের বর্ণনা থেকে স্থানীয়ভাবে Sigma rule তৈরি করবে। রেকর্ড করা Windows event-এ rule পরীক্ষা করে নির্দিষ্ট ভুলের প্রমাণ দিয়ে সংশোধন করা হবে। প্রতিটি detection-এর সঙ্গে মূল event শনাক্ত করা যাবে।

## গবেষণার প্রশ্ন

১. আগে না-দেখা Windows session-এ analyst-এর লেখা rule, model-এর প্রথম draft ও পূর্ণ PurpleLoop-এর recall এবং false-alert খরচ কেমন?

২. বাস্তবে পাওয়া field, দলের উদাহরণ থেকে retrieval ও সীমিত repair আলাদাভাবে কতটা কাজে আসে? একই আচরণের ভিন্ন recording-এও কি উন্নতি বজায় থাকে?

৩. Alert ও rule সংখ্যার নির্দিষ্ট সীমায় কোন সমন্বয় সবচেয়ে বেশি যাচাইকৃত ATT&CK technique কভার করে? কোন পদ্ধতি ভালো হবে তা পরীক্ষার ফল নির্ধারণ করবে।

## পরিধি ও চূড়ান্ত ফল

প্রথমে পাঁচটি case নিয়ে prototype তৈরি হবে। পূর্ণ মূল্যায়নে থাকবে ৮–১৫টি Windows technique এবং প্রতিটিতে ৩–৫টি স্বাধীন capture। জমা দেওয়া হবে labelled EVTX dataset, চালানো যায় এমন offline pipeline, version-সহ rules ও evidence, বাজেট অনুযায়ী portfolio, dashboard এবং থিসিসের ফল। কার্যকারিতার দাবি সীমাবদ্ধ থাকবে পরীক্ষিত lab workload-এ।

# Windows lab, dataset ও label

বিচ্ছিন্ন Windows VM-এ Sysmon ও Windows Event Log ব্যবহার করবেন। Operator অনুমোদিত কাজ রেকর্ড করবেন। সাধারণ ব্যবহার, প্রশাসনিক কাজ ও maintenance আলাদা benign session-এ রেকর্ড হবে। Automation এই recordings প্রক্রিয়া করবে। মূল EVTX সুরক্ষিত রেখে logging configuration ও host-এর ছদ্মনাম সংরক্ষণ করুন।

| প্রথম পাঁচটি case                    | যে evidence যাচাই করবেন                                                                                              |
|------------------------------------|----------------------------------------------------------------------------------------------------------------------|
| T1059.001 PowerShell               | Process creation ও চালু থাকলে script-block record। স্বাভাবিক প্রশাসনিক কাজও রাখুন।                                       |
| T1003.001 LSASS Memory             | Sysmon 10-এ process access দেখা যায়। বৈধ access আলাদা label দিন। শুধু access দেখে credential dumping দাবি করা যাবে না। |
| T1547.001 Registry Run Keys        | Sysmon 13-এর মতো event-এ প্রত্যাশিত Registry object ও value মিলিয়ে দেখুন। বৈধ startup entry-ও রাখুন।                     |
| T1053.005 Scheduled Task           | Auditing চালু থাকলে Security 4698 ও task-এর পরিচয় case record-এর সঙ্গে মিলিয়ে দেখুন।                                    |
| T1082 System Information Discovery | প্রত্যাশিত process record ও context মিলিয়ে নিয়মিত inventory কাজ আলাদা করুন।                                             |

পরের পাঁচটি প্রস্তাবিত technique হলো local account creation (T1136.001), local account discovery (T1087.001), process discovery (T1057), network configuration discovery (T1016) এবং Windows command shell (T1059.003)। মূল্যায়নের আগে তালিকা স্থির করুন।

কাজের প্রস্তাবিত লক্ষ্য ১০টি technique × ৪টি স্বাধীন capture। প্রতিটিতে একটি development, একটি validation ও দুটি test capture রাখুন। একই host-day ও একটি recording-এর সব অনুলিপি একই ভাগে রাখবেন। Benign সময়ের লক্ষ্য যথাক্রমে ৪০/৮০/৮০, মোট ২০০ host-hours। একই host-এর প্রকৃত পর্যবেক্ষিত সময় একবার গুনুন। Rule লেখার আগে reviewers প্রত্যাশিত event label করবেন এবং test labels আলাদা রাখবেন।

# সিস্টেমের ধাপ ও প্রমাণ সংরক্ষণ

## ১. Case নির্ধারণ

প্রতি brief-এ আচরণ, technique ID, log source, দৃশ্যমান field, কাছাকাছি benign কাজ ও গ্রহণযোগ্য evidence লিখুন। আলাদা manifest-এ raw file hash, capture ID, host, UTC সময়, provider, channel ও প্রত্যাশিত record ID রাখুন।

## ২. Draft তৈরি ও পরীক্ষা

Python development logs-এর field profile তৈরি করবে এবং দলের লেখা উদাহরণ বেছে নেবে। Retrieval থেকে analyst ও public benchmark rules আলাদা রাখুন। Ollama Sigma YAML তৈরি করবে। pySigma parse করার পর field, modifier ও backend support পরীক্ষা করুন। Model digest, prompt, configuration ও rule hash রাখুন।

## ৩. Replay ও event যাচাই

প্রতি log source-এ পরিচিত positive control পরীক্ষা করুন। Hayabusa দিয়ে EVTX-এ candidate rules চালান। Alert-এর host, channel, record ও আচরণ প্রত্যাশিত evidence-এর সঙ্গে মিলিয়ে দেখুন। আগে নির্ধারিত subset-এ নথিভুক্ত mapping দিয়ে Chainsaw ফল মিলিয়ে মতভেদ বা unsupported condition লিখুন।

## ৪. নির্দিষ্ট সীমায় repair

Development-এর miss ও false alert সংশ্লিষ্ট field-সহ model-কে দিন। প্রথম draft-এর পরে সর্বোচ্চ দুইবার সংশোধন হবে। একই hash ফিরে এলে, লক্ষ্য পূরণ হলে বা সীমা শেষ হলে থামুন। আগের সংস্করণ রেখে একই মানদণ্ডে তুলনা করুন।

## ৫. স্থানীয়ভাবে ফল দেখানো

SQLite-এ run ও rule history থাকবে। Parquet ও DuckDB event-ভিত্তিক বিশ্লেষণে ব্যবহৃত হবে। FastAPI ফল সরবরাহ করবে এবং Streamlit verdict থেকে rule version ও event দেখাবে। লক্ষ্য record 310 হলেও শুধু বৈধ record 312 মিললে একটি miss ও একটি false alert লিখুন।

# পরীক্ষা, মেট্রিক ও rule portfolio

তিনটি পদ্ধতি স্থির করুন। Analyst model output দেখার আগে স্বাধীনভাবে rule লিখবেন। Direct LLM একটি prompt থেকে একবার draft দেবে। Full PurpleLoop field grounding, নিজস্ব উদাহরণ ও bounded repair ব্যবহার করবে। একই brief, engine, mapping ও held-out capture রাখুন। দুই model-পদ্ধতিতে model ও settings একই হবে। পূর্ণ পদ্ধতি থেকে একবারে একটি অংশ সরিয়ে আবার ফল মাপুন।

| মাপকাঠি               | গণনার নিয়ম                                                                                                                                                       |
|-----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| বৈধতা                 | সব draft-এর মধ্যে parse হওয়া এবং engine-এ চালানো যায় এমন rule আলাদাভাবে গুনুন। ব্যর্থ draft-ও রাখুন।                                                                   |
| Case recall           | নিজস্ব evidence-সহ ধরা positive case ভাগ মূল্যায়নযোগ্য positive case। সব পরিকল্পিত case ও telemetry-ঘাটতির সংখ্যাও দিন।                                                |
| False-alert খরচ       | ১,০০০ × unique benign alerts / প্রকৃত benign host-hours। এক event-এ একাধিক rule মিললে host, provider, channel, UTC ও record ID ধরে একবার গুনুন।                      |
| Robustness ও অনিশ্চয়তা | মূল recording ও variation উভয়টিতে ধরা জোড়া গুনুন। Raw counts ও session বা host-day ধরে paired 95% cluster bootstrap interval দিন। ছোট sample-এ অনিশ্চয়তা বেশি থাকবে। |

Validation data দিয়ে rule–technique coverage ও rule–benign event matrix তৈরি করুন। Integer programming alert budget ও rule সংখ্যার সীমায় সর্বাধিক স্বতন্ত্র যাচাইকৃত technique বাছবে। একই candidates ও সীমা দিয়ে greedy selection তুলনা করুন। প্রস্তাবিত বাজেট প্রতি ১,০০০ benign host-hours-এ ২৫টি unique alert ও সর্বোচ্চ আটটি rule। ৮০ validation ঘণ্টায় দুটি unique alert গ্রহণযোগ্য। ফল দেখার আগে বাজেট স্থির করুন এবং দুটি portfolio অপরিবর্তিত রেখে test-এ মাপুন।

# ১২ সপ্তাহের বাস্তবায়ন পরিকল্পনা

| সপ্তাহ | কাজ                                                                            | ফল                       |
|-------|--------------------------------------------------------------------------------|--------------------------|
| 1     | প্রশ্ন, case, split, model ও বাজেট স্থির করুন।                                     | Protocol ও case register |
| 2     | Windows logging প্রস্তুত করে positive control যাচাই করুন। Benign recording শুরু করুন। | Source ও field matrix    |
| 3     | Pilot EVTX ও label সংগ্রহ ও review করুন। Hash ও split যাচাই করুন।                 | Capture manifest         |
| 4     | পাঁচ case-এ brief থেকে evidence-সহ verdict পর্যন্ত চালান।                         | কার্যকর MVP               |
| 5     | মূল পরীক্ষার capture পূরণ করে rule লেখার আগে test labels আলাদা রাখুন।              | স্থির dataset             |
| 6     | Analyst ও model baseline তৈরি করে সীমিত সংশোধন নথিভুক্ত করুন।                     | Rule history             |
| 7     | সব পদ্ধতি replay করে নির্ধারিত subset Chainsaw-তে মিলিয়ে দেখুন।                   | মতভেদের তালিকা           |
| 8     | Variation পরীক্ষা করে একবারে একটি অংশ সরিয়ে ফল মাপুন।                            | Robustness table         |
| 9     | Validation-এ portfolio বেছে সিদ্ধান্ত স্থির করুন।                                  | দুটি স্থির portfolio       |
| 10    | Held-out data খুলে count, খরচ ও interval গণনা করুন।                              | চূড়ান্ত ফলের টেবিল         |
| 11    | Evidence dashboard, ফলাফল ও সীমাবদ্ধতা লিখুন।                                    | Dashboard ও থিসিস খসড়া   |
| 12    | অন্য সদস্যকে দিয়ে সংরক্ষিত run offline পুনরায় চালিয়ে পার্থক্য যাচাই করুন।             | পুনঃপরীক্ষার প্যাকেজ        |

# কারিগরি উৎস ও হস্তান্তর

আলোচনায় দেওয়া দশটি লিংকে নয়টি স্বতন্ত্র repository ছিল। Starter Pack দুবার এসেছে। মূল proposal-এর pySigma অতিরিক্ত বাস্তবায়ন-উৎস। প্রতিটির ব্যবহার নিচে দেওয়া হলো।

| Repository | PurpleLoop-এ ব্যবহার |
|---|---|
| [<u>soc-detection-lab</u>](https://github.com/J0ohnnyy/soc-detection-lab)<br>J0ohnnyy | Windows telemetry যাচাই ও কাছাকাছি benign case নির্ধারণ। |
| [<u>purple-team-detection-lab</u>](https://github.com/Mithilreddy62/purple-team-detection-lab)<br>Mithilreddy62 | Parsing, telemetry পাওয়া ও rule match আলাদা করা। |
| [<u>purpleforge</u>](https://github.com/scthornton/purpleforge)<br>scthornton | প্রতিটি verdict-কে run, rule ও evidence-এর সঙ্গে যুক্ত করা। |
| [<u>detection-engineering-starter-pack</u>](https://github.com/rfackroyd/detection-engineering-starter-pack)<br>rfackroyd | Design ও robustness-এর উৎস দিয়ে case card লেখা। |
| [<u>sigma</u>](https://github.com/SigmaHQ/sigma)<br>SigmaHQ | Retrieval থেকে আলাদা রেখে ঐচ্ছিক community rule তুলনা। |
| [<u>Wraith</u>](https://github.com/locallhosts/Wraith)<br>locallhosts | Benign noise ও variation পরীক্ষার নকশা। |
| [<u>purple-loop</u>](https://github.com/jayelbotvibe-web/purple-loop)<br>jayelbotvibe-web | Source control ও অসংশ্লিষ্ট event বাদ দেওয়ার নিয়ম। |
| [<u>llm-purple-team-automation</u>](https://github.com/kushagra-patel1011/llm-purple-team-automation)<br>kushagra-patel1011 | পূর্বলিখিত rule lookup ও keyword scoring সহজ তুলনা হিসেবে রাখা। |
| [<u>purpleloop</u>](https://github.com/JacobRHess/purpleloop)<br>JacobRHess | Saved fixture replay ও নতুন capture আলাদা দেখানো। |
| [<u>pySigma</u>](https://github.com/SigmaHQ/pySigma)<br>SigmaHQ | Engine replay-এর আগে Sigma candidate parse করা। |

হস্তান্তরে থাকবে protocol, EVTX hashes ও labels, software ও model version, rules ও revision history, evidence, metrics, নির্বাচিত portfolio ও offline replay নির্দেশনা। সফল detection-এর সঙ্গে telemetry ঘাটতি ও নেতিবাচক ফলও প্রকাশ করুন। Production-এ কার্যকারিতা জানতে আলাদা মূল্যায়ন প্রয়োজন।
