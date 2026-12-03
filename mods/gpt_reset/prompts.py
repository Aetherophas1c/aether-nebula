"""Keep-alive question picker: bilingual, varied, and never repeated for the same account.

Three pools feed it:
- ``question_bank.json``: hard questions from open exam / benchmark datasets
  (built by ``tools/build_question_bank.py``);
- the everyday questions below, written to read like a real person typing;
- the user's own questions from the panel.

Each pick also gets a random lead-in / closing that fits the question type, so the
same base question never produces identical text twice. Repeats are tracked on the
base question, not the wrapped text.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

BANK_PATH = Path(__file__).resolve().parent / "question_bank.json"
_CJK = re.compile(r"[\u3400-\u9fff]")

NATURAL_EN = [
    "Is it worth learning Rust if I mostly write Python scripts at work?",
    "My sourdough keeps coming out dense. What am I probably doing wrong?",
    "What's the actual difference between a Roth IRA and a traditional IRA?",
    "Why does the moon look so much bigger when it's near the horizon?",
    "Can you put together a 20 minute bodyweight workout I can do in a small apartment?",
    "I have chicken thighs, rice, spinach and a couple of lemons. What should I make tonight?",
    "How do noise cancelling headphones actually cancel noise?",
    "Why do cats knock stuff off tables on purpose?",
    "What should I check before buying a used car from a private seller?",
    "Any tricks for falling asleep when my brain won't shut off?",
    "How do I politely decline a meeting I don't really need to be in?",
    "Can you explain how a mortgage amortization schedule works?",
    "What's the right way to clean a cast iron pan without ruining the seasoning?",
    "Why is the sky orange at sunset but blue at noon?",
    "What are some good two-player board games that aren't chess?",
    "How do I write a cover letter when I'm switching careers?",
    "If I add $200 a month to an account at 5% interest, roughly what do I have after 10 years?",
    "What's the difference between baking soda and baking powder, and can I swap them?",
    "How does a heat pump heat a house when it's freezing outside?",
    "What's a good way to start learning to draw as a complete beginner?",
    "Why do onions make you cry, and is there a way to stop it?",
    "How do I get my houseplants through the winter without them dying?",
    "What's the difference between weather and climate, in simple terms?",
    "How do I ask for a raise without it being awkward?",
    "Why do some airplanes leave long white trails and others don't?",
    "What's a realistic plan to run a 5K if I can barely run for 2 minutes now?",
    "How do vaccines train the immune system? Keep it simple please",
    "What's the best way to memorize vocabulary when learning Spanish?",
    "Why does bread go stale faster in the fridge?",
    "How do I set up a budget if my income changes every month?",
    "What's the difference between RAM and storage? My laptop has 16GB and 512GB",
    "How do tides work, and why are there two a day?",
    "What should I pack for a week-long hiking trip in early autumn?",
    "Is there a good rule of thumb for how much to tip in different countries?",
    "How do I get rid of fruit flies in the kitchen?",
    "Why do we get hiccups?",
    "What are some easy weeknight dinners that don't need an oven?",
    "How does GPS figure out where I am?",
    "What's the difference between an LLC and a sole proprietorship?",
    "How do I keep my phone battery healthy over the long run?",
    "Why does ice float when most solids sink in their own liquid?",
    "What's a good beginner telescope setup and what can I actually see with it?",
    "How should I prepare for a behavioral interview?",
    "Why do some people get carsick and others don't?",
    "How do I make a cheap coffee taste less bitter?",
    "What's the difference between a virus and a bacterium?",
    "How do solar panels still produce power on cloudy days?",
    "Can you recommend a few classic sci-fi novels for someone who liked The Martian?",
    "What's the easiest way to get started with Git if I've never used it?",
    "Why do leaves change color in the fall?",
    "How do I unclog a slow bathroom sink without harsh chemicals?",
    "What's a good way to explain fractions to a 9 year old?",
    "How do credit scores actually get calculated?",
    "Why is it hotter in summer if the Earth is farther from the sun then?",
    "What's a simple stretching routine for someone who sits all day?",
    "How do I convert a recipe that serves 4 into one that serves 6?",
    "What makes a good password, and are password managers safe?",
    "How do bees make honey?",
    "What's the difference between an SSD and an HDD in real-world use?",
    "How long can cooked rice safely sit in the fridge?",
    "What are some good habits for keeping a clean inbox?",
    "Why does my voice sound weird on recordings?",
    "How do I choose between a Kindle and a regular tablet for reading?",
    "What's the deal with time zones that are offset by 30 minutes?",
    "How do I start composting in a small backyard?",
    "Why do we have leap years, and why is 1900 not one?",
    "What should I look for when picking a running shoe?",
    "How do I explain what I do as a data analyst to my grandma?",
    "What's an easy way to estimate a 15% tip in my head?",
    "Why do mirrors flip left and right but not up and down?",
    "How do I make my small living room feel bigger?",
    "What's the difference between espresso and regular coffee besides strength?",
    "How do I get better at mental math?",
    "Why do planes fly at around 35,000 feet?",
    "What's a good way to practice public speaking on my own?",
    "How do I tell if an avocado is ripe without squeezing it to death?",
    "Can you explain what an index fund is like I'm new to investing?",
    "How does a refrigerator keep things cold?",
    "What are some fun things to do on a rainy weekend with kids?",
    "Why do we see lightning before we hear thunder?",
    "How do I write a good README for a small side project?",
    "What's the difference between 'affect' and 'effect'? I always mix them up",
    "How do I keep basil alive on a windowsill?",
    "Why does popcorn pop?",
    "What's the most efficient way to learn touch typing?",
    "How do electric cars handle really cold weather?",
    "What should a beginner know before adopting a dog?",
    "How do I get a stubborn stripped screw out?",
    "Why does the ocean look blue but water in a glass is clear?",
    "Can you help me plan a 3-day trip to Kyoto?",
    "How do I tell if I'm overwatering a succulent?",
    "What's the difference between a crocodile and an alligator?",
    "How do I negotiate rent with a landlord?",
    "Why do we yawn, and why is it contagious?",
    "How do I keep my focus when working from home?",
    "What's a good structure for a 5 minute presentation?",
    "How do I get the smell out of a water bottle?",
    "Why do stars twinkle but planets mostly don't?",
    "How do I pick a good watermelon at the store?",
    "What are a few beginner-friendly woodworking projects?",
]

NATURAL_ZH = [
    "绿萝叶子发黄，是浇水太多了吗？",
    "第一次去日本自由行，有什么要提前准备的？",
    "Excel 里怎么快速把一列数据去重？",
    "为什么冬天开车油耗会明显变高？",
    "怎么挑西瓜才能挑到熟的？",
    "跑步跑完膝盖有点疼，是姿势不对吗？",
    "家里 Wi-Fi 一到晚上就特别卡，可能是什么原因？",
    "想学吉他，自学和报班哪个更合适？",
    "番茄炒蛋怎么做鸡蛋才嫩？",
    "为什么飞机起飞降落的时候耳朵会疼？",
    "米饭煮完放冰箱，第二天再吃有问题吗？",
    "手机电池怎么用才能更耐用？",
    "租房的时候签合同要注意哪些坑？",
    "为什么洋葱切的时候会辣眼睛？有什么办法吗？",
    "每天坐着上班，腰酸背痛有什么简单的拉伸动作？",
    "怎么跟领导提加薪比较不尴尬？",
    "复利到底是怎么算的？每个月存一千，十年后大概有多少？",
    "为什么天空是蓝的，日落的时候又变成橙色？",
    "猫为什么喜欢把桌上的东西推下去？",
    "第一次养狗需要准备些什么？",
    "Python 和 JavaScript，零基础先学哪个？",
    "怎么去除新家具的甲醛味？",
    "为什么面包放冰箱反而更容易变硬？",
    "想练出好看的字，有什么入门方法？",
    "空调制热和电暖器哪个更省电？",
    "为什么月亮在地平线附近看起来特别大？",
    "做 PPT 怎么配色才不土？",
    "怎么判断牛油果熟了没有？",
    "简历上的项目经历怎么写更有说服力？",
    "为什么冰会浮在水面上？",
    "熬夜之后怎么调整作息比较快？",
    "怎么给小学生讲明白分数？",
    "电动车冬天续航为什么会缩水？",
    "红烧肉怎么做才能肥而不腻？",
    "想开始记账，用什么方法比较容易坚持？",
    "为什么打雷的时候总是先看到闪电后听到雷声？",
    "绿植放在室内，多久浇一次水比较合适？",
    "背英语单词有什么效率高的方法？",
    "为什么有的人坐车容易晕车？",
    "怎么在家做一杯好喝的手冲咖啡？",
    "固态硬盘和机械硬盘实际用起来差别大吗？",
    "为什么秋天树叶会变黄变红？",
    "第一次面试紧张怎么办？",
    "怎么快速学会五笔或者提高打字速度？",
    "为什么会打嗝？怎么止住？",
    "周末带孩子在家能玩些什么？",
    "怎么挑一双适合跑步的鞋？",
    "冰箱里的异味怎么去掉？",
    "为什么每四年有一个闰年？",
    "想学做饭，从哪几道家常菜开始比较好？",
    "怎么防止眼镜起雾？",
    "太阳能板阴天还能发电吗？",
    "猫咪不爱喝水怎么办？",
    "为什么录音里听到的自己的声音很奇怪？",
    "怎么把小客厅布置得显得宽敞一点？",
    "长时间看屏幕眼睛干涩，有什么缓解办法？",
    "多肉植物叶子发软是怎么回事？",
    "怎么用最简单的话解释什么是指数基金？",
    "为什么镜子里左右是反的，上下却不反？",
    "第一次去爬山要带哪些东西？",
    "Git 新手应该先掌握哪几个命令？",
    "为什么星星会一闪一闪的？",
    "饺子皮怎么擀才又圆又薄？",
    "怎么提高心算速度？",
    "毛衣起球了怎么处理？",
    "为什么海水是咸的，河水却不咸？",
    "想读点科幻小说，有什么入门推荐？",
    "怎么才能早上不赖床？",
    "家里水槽下水慢，不用化学剂怎么疏通？",
    "做菜放盐是早放好还是晚放好？",
    "为什么飞机一般飞在一万米左右的高度？",
    "怎么提高在会议上发言的表达能力？",
    "蜜蜂是怎么酿蜜的？",
    "养一缸鱼，新手应该注意什么？",
    "为什么切开的苹果放一会儿就变黄？",
    "去健身房第一次，应该怎么安排训练？",
    "怎么写一份让人愿意看的周报？",
    "为什么冬天比夏天更容易静电？",
    "茶叶怎么保存才不容易变味？",
    "想学摄影，手机拍照有什么构图技巧？",
    "为什么冬天的时候手脚总是冰凉？",
    "怎么跟房东谈降房租？",
    "为什么猫咪会发出呼噜声？",
    "旅行的时候怎么打包行李最省空间？",
    "孩子总是拖拉写作业，有什么好办法？",
    "怎么用番茄工作法提高效率？",
    "为什么爆米花加热会爆开？",
    "自行车链条掉了怎么自己装回去？",
    "有什么适合两个人玩的桌游推荐？",
    "为什么热水有时候比冷水结冰还快？",
    "怎么挑选一台适合办公的笔记本电脑？",
    "每天喝几杯咖啡算是合适的？",
    "怎么把旧照片扫描得清楚一点？",
    "为什么有的人喝咖啡完全不影响睡觉？",
    "想去京都玩三天，行程怎么安排比较好？",
    "怎么判断西兰花新不新鲜？",
    "为什么下雨前会觉得特别闷？",
    "做蛋糕总是塌，是哪里出了问题？",
    "怎么给爸妈解释什么是云盘？",
]

# Lead-ins and closings per (language, kind). Empty strings keep plain questions common.
WRAPPERS: dict[tuple[str, str], tuple[list[str], list[str]]] = {
    ("en", "math"): (
        ["", "", "", "Can you help me with this one?\n\n", "My kid brought this home and I want to explain it right:\n\n",
         "I keep getting a different answer than the book on this:\n\n", "How would you set this up?\n\n",
         "quick math check:\n\n", "Word problem from a practice sheet:\n\n", "Not sure where I'm going wrong here.\n\n"],
        ["", "", "", "\n\nPlease show the steps.", "\n\nCan you walk me through it?",
         "\n\nWhat's the answer, and how did you get it?", "\n\nJust the key steps is fine."],
    ),
    ("en", "mcq"): (
        ["", "", "Which one is right, and why?\n\n", "Practice question I got wrong:\n\n",
         "Studying for an exam, can you explain this one?\n\n", "I narrowed it down to two but can't decide:\n\n",
         "From my review sheet:\n\n"],
        ["", "", "\n\nAlso, why are the other options wrong?", "\n\nA short explanation is fine.",
         "\n\nWhat's the reasoning behind it?"],
    ),
    ("en", "logic"): (
        ["", "Logic question from a practice test:\n\n", "Can you reason through this one?\n\n", "This one confused me:\n\n"],
        ["", "\n\nWhich option is it, and why?", "\n\nPlease explain the reasoning step by step."],
    ),
    ("zh", "mcq"): (
        ["", "", "这道题选什么？\n", "复习时遇到的一道题：\n", "这题我有点拿不准：\n", "帮我看看这道题：\n",
         "请教一道题：\n", "刷题刷到的，没想明白：\n"],
        ["", "", "\n讲一下思路。", "\n简单说说为什么。", "\n其他几个选项错在哪？", "\n麻烦写一下解题过程。"],
    ),
    ("zh", "logic"): (
        ["", "一道逻辑推理题：\n", "行测里的一道题，帮忙分析下：\n", "这道逻辑题怎么想？\n"],
        ["", "\n答案选哪个？为什么？", "\n请写一下推理过程。"],
    ),
}
# Natural questions only get an occasional casual opener; ``True`` lowercases the question's first letter.
CASUAL_LEADS = {
    "en": [("Quick question: ", False), ("Hey, ", False), ("Random question, but ", True), ("Okay so ", True)],
    "zh": [("请问", False), ("想问一下，", False), ("问个问题：", False), ("顺便问下，", False)],
}


def question_key(text: str) -> str:
    """Stable id of a base question (whitespace- and case-insensitive)."""
    norm = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


def detect_lang(text: str) -> str:
    return "zh" if _CJK.search(text) else "en"


@lru_cache(maxsize=1)
def load_bank() -> tuple[dict[str, Any], ...]:
    try:
        data = json.loads(BANK_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(item for item in data.get("items") or [] if isinstance(item, dict) and item.get("t"))


def _wrap(rng: random.Random, text: str, lang: str, kind: str) -> str:
    if kind in ("natural", "custom"):
        if rng.random() < 0.2:
            lead, lower = rng.choice(CASUAL_LEADS[lang])
            if lower and text[:1].isupper() and not text[1:2].isupper():
                text = text[0].lower() + text[1:]
            text = lead + text
        if lang == "en" and kind == "natural" and rng.random() < 0.12:
            text = text[0].lower() + text[1:].rstrip("?")  # people often type lazily
        return text
    leads, tails = WRAPPERS.get((lang, kind), ([""], [""]))
    return f"{rng.choice(leads)}{text}{rng.choice(tails)}"


def pick_prompt(
    rng: random.Random,
    *,
    used: Iterable[str] = (),
    custom: Iterable[str] = (),
    bank: Iterable[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """Pick a never-used base question (EN or ZH at random) and dress it up.

    Mix when custom questions exist: ~20% custom, ~30% everyday, ~50% hard;
    otherwise ~35% everyday and ~65% hard. A pool that is used up falls through
    to the next one; only when everything is used does a repeat happen.
    """
    used_set = set(used)
    items = tuple(bank) if bank is not None else load_bank()

    def fresh(cands: Iterable[tuple[str, str, str, str]]) -> list[tuple[str, str, str, str]]:
        return [c for c in cands if question_key(c[0]) not in used_set]

    def natural(lang: str) -> list[tuple[str, str, str, str]]:
        return [(q, lang, "natural", "natural") for q in (NATURAL_EN if lang == "en" else NATURAL_ZH)]

    custom_pool = fresh((c.strip(), detect_lang(c), "custom", "custom") for c in custom if str(c).strip())
    roll = rng.random()
    first = rng.choice(("en", "zh"))
    pool: list[tuple[str, str, str, str]] | None = None
    # Try the chosen language first, then the other one, before ever repeating a question.
    for lang in (first, "zh" if first == "en" else "en"):
        natural_pool = fresh(natural(lang))
        hard_pool = fresh((i["t"], i.get("l", "en"), i.get("k", "mcq"), i.get("s", "bank")) for i in items if i.get("l") == lang)
        if custom_pool:
            order = (
                [custom_pool, natural_pool, hard_pool] if roll < 0.2
                else [natural_pool, hard_pool, custom_pool] if roll < 0.5
                else [hard_pool, natural_pool, custom_pool]
            )
        else:
            order = [natural_pool, hard_pool] if roll < 0.35 else [hard_pool, natural_pool]
        pool = next((p for p in order if p), None)
        if pool:
            break
    if not pool:  # every question has been used for this account: repeat rather than stop
        pool = natural(first)
    base, base_lang, kind, source = rng.choice(pool)
    return {
        "text": _wrap(rng, base, base_lang, kind),
        "key": question_key(base),
        "lang": base_lang,
        "kind": kind,
        "source": source,
    }
