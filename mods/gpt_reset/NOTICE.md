# 第三方数据说明（question_bank.json）

`question_bank.json` 是保活用的困难题库。它只包含从下列公开数据集抽样的**题目**，不含答案。题目已过滤：去掉需要看图的题，以及涉及暴力、犯罪、毒品、色情、赌博、宗教、政治、军事等内容的题。每道题仍沿用它所属数据集的许可：

| 数据集 | 作者 / 来源 | 许可 |
| :--- | :--- | :--- |
| GSM8K | OpenAI, <https://github.com/openai/grade-school-math> | MIT |
| AQuA-RAT | Google DeepMind, <https://github.com/google-deepmind/AQuA> | Apache-2.0 |
| MMLU | Hendrycks et al., <https://github.com/hendrycks/test> | MIT |
| C-Eval | HKUST NLP 等, <https://github.com/hkust-nlp/ceval> | CC BY-NC-SA 4.0 |
| LogiQA（经 AGIEval 整理） | Liu et al., <https://github.com/lgw863/LogiQA-dataset> | CC BY-NC-SA 4.0 |

来自 C-Eval 和 LogiQA 的题目按 [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/) 提供：

- 仅限**非商业**使用；
- 转发时请保留本说明；
- 修改后的版本须以相同许可发布。
