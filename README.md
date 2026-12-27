# sec-kg: 공개 보안 데이터 지식그래프 + GraphRAG

MITRE ATT&CK, CISA KEV(실제 악용 취약점 목록), CVE 레코드를 모아 PostgreSQL 하나에
정형 테이블, 그래프(Apache AGE), 벡터(pgvector)를 함께 올리는 프로젝트입니다.
최종 목표는 "이 그룹이 악용한 취약점과 막을 수 있는 완화책은?" 같은 질문에 그래프 경로와 근거 문서를 함께 답하는 질의응답입니다.

## 구조

```mermaid
flowchart LR
  subgraph 수집
    A[ATT&CK STIX] --> R[(data/raw)]
    K[CISA KEV] --> R
    C[CVE JSON 5] --> R
  end
  R --> B[bronze.raw_document<br/>원본 JSONB, sha256 증분]
  B --> S[silver 정형 테이블<br/>SQL 변환]
  S --> Q{품질 검사<br/>ops.dq_result}
  Q -->|통과| G[(gold: AGE 그래프 seckg)]
  S --> E[이름 통합 ER<br/>gold.vendor/product]
  E --> G
  S --> V[(gold.chunk<br/>pgvector)]
  G --> QA[GraphRAG 질의응답]
  V --> QA
```

| 층 | 테이블 | 하는 일 |
|---|---|---|
| bronze | `bronze.raw_document` | 소스 문서를 JSONB로 그대로 보관. 내용 해시가 바뀐 문서만 갱신, 사라진 문서는 삭제 |
| silver | `attack_object`, `attack_relationship`, `kev`, `cve`, `cve_affected`, `mention` | `sql/01x_*.sql`로 정형화. 폐기·중단된 ATT&CK 객체 제외 |
| gold | AGE 그래프 `seckg`, `vendor(_alias)`, `product(_alias)`, `chunk` | 그래프, 이름 통합 결과, 검색용 청크와 임베딩 |
| ops | `ingest_run`, `dq_result` | 단계별 실행 이력, 품질 검사 결과 (실패하면 그래프 적재 중단) |

### 그래프 모델

| 노드 | 출처 |
|---|---|
| Tactic, Technique, Group, Software, Mitigation | ATT&CK |
| CVE (점수, KEV 여부, 랜섬웨어 사용 여부) | CVE 레코드 + KEV |
| CWE | CVE·KEV의 약점 분류 |
| Vendor, Product | 이름 통합(ER) 결과 (`gold.vendor`, `gold.product`) |

| 엣지 | 의미 |
|---|---|
| `IN_TACTIC` | 기법 → 전술 |
| `SUBTECHNIQUE_OF` | 하위 기법 → 상위 기법 |
| `USES` | 그룹·소프트웨어 → 기법·소프트웨어 |
| `MITIGATES` | 완화책 → 기법 |
| `EXPLOITS` | 그룹·소프트웨어 → CVE (ATT&CK 본문에서 추출) |
| `HAS_WEAKNESS` | CVE → CWE |
| `AFFECTS` | CVE → 제품 |
| `MADE_BY` | 제품 → 벤더 |

## 집 PC에서 실행 (Windows, PowerShell)

Docker Desktop, Python 3.11 이상, Ollama가 필요합니다. 모든 모델이 로컬에서 돌아가 외부 API 키가 없어도 됩니다.
자세한 순서와 확인할 결과는 `RUN_HOME.md`에 있습니다.

```powershell
cd C:\dev\sec-kg
ollama pull qwen2.5:7b                # 답변용 LLM (약 4.7GB)
ollama pull bge-m3                    # 임베딩 (약 1.2GB)
docker compose up -d --build          # PostgreSQL + AGE + pgvector (localhost:5433)
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python pipeline.py all   # 스키마 → 수집 → bronze → silver(+품질 검사) → ER → 그래프 → 검색 색인
```

질의 예시는 `sql\queries_example.sql`에 있습니다.

```powershell
Get-Content sql\queries_example.sql | docker exec -i seckg-db psql -U kg -d kg
```

## 시험 실행 결과 (2026-12-26, 테스트 서버)

| 항목 | 값 |
|---|---|
| ATT&CK STIX 객체 (bronze) | 26,871 |
| KEV (카탈로그 2026.12.23) | 1,867 |
| CVE 레코드 | 1,899 (대상 1,900, 1건은 저장소에 없음) |
| 그래프 노드 / 엣지 | 5,030 / 25,583 (ER 뒤 벤더·제품 포함) |
| 같은 CVE에서 KEV와 CVE 레코드의 벤더가 같은 엔터티인 비율 | 74.3% → ER 뒤 97.8% |
| 재실행 시 bronze 변경 건수 | 0 (증분 처리 확인) |
| 전체 재처리 시간 (`all --offline`) | 약 14초 |

벤더 표기 차이 예: `Microsoft` / `Microsoft Corporation`, `Apache` / `Apache Software Foundation`,
`Broadcom` / `VMware`, `Meta Platforms` / `Facebook`, `Citrix` / `NetScaler`.

## 이름 통합(ER)

같은 CVE를 두고 KEV는 `VMware`를 `Broadcom`으로, CVE 레코드는 `Microsoft Corporation`처럼 법인명으로 적습니다.
`seckg/er.py`가 정밀도를 먼저 챙기는 4단계로 표기를 묶습니다.

| 단계 | 방법 | 대상 | 묶인 표기 수 | KEV-CVE 벤더 일치율 (누적) |
|---|---|---|---|---|
| 0 | 원문 그대로 | | | 74.3% |
| 1 normalize | 법인 접미사·기호·도메인 제거 후 같으면 | 모든 표기 | 78 | 92.4% |
| 2 prefix | 짧은 이름이 긴 이름의 앞부분이면 | 같은 CVE에 함께 나온 쌍만 | 11 | |
| 3 fuzzy | 문자열 유사도 85 이상 | 같은 CVE에 함께 나온 쌍만 | 2 | 95.0% |
| 4 manual | 인수합병·개명 사전 `er_aliases.csv` (근거 포함) | | 18 | 97.8% |

- 2·3단계는 "같은 CVE에 함께 나왔다"는 근거가 있을 때만 씁니다. 엉뚱한 쌍을 비교하지 않게 하는 블로킹입니다.
- 묶지 않은 22쌍은 `gold.er_candidate`에 남겨 사람이 판단합니다 (예: `Android` / `Google`, `Cisco` / `IntelliShield`처럼 벤더가 아니라 제품이나 버그 관리 체계 이름인 경우).
- 최종 일치율이 95% 아래로 떨어지면 원본 표기 방식이 바뀐 것으로 보고 파이프라인을 멈춥니다.
- 표기 432개 → 벤더 323개, 제품 801개. 자동·수동으로 묶은 109건은 사람이 다시 확인해야 합니다.

## 경량 모드 (Docker 없이)

`export_lite.py`가 PostgreSQL의 그래프·엔터티·문서를 SQLite 파일 하나(`lite/seckg_lite.sqlite`, 약 7MB)로 내보내고,
`lite.py`가 같은 엔터티 연결 규칙과 그래프 확장 문장으로 질의응답을 돌립니다. 가상화를 켤 수 없는 단일 PC나
폐쇄망 PC에 배포할 때를 위한 형태이며, 임베딩은 받는 PC의 Ollama(bge-m3)가 만듭니다.
같은 질문 6개로 두 모드의 그래프 사실 수를 비교하면 모두 같았고, 상한(LIMIT)에 걸리는 질문에서만 뽑힌 항목이 일부 달랐습니다(AGE 질의에 정렬이 없어서).

## GraphRAG 질의응답

```powershell
.venv\Scripts\python ask.py "APT28이 악용한 취약점과 막을 수 있는 완화책은?"
.venv\Scripts\python ask.py "VMware 제품 취약점을 악용한 그룹은?" --dry-run   # 모델을 부르지 않고 근거만 확인
.venv\Scripts\python eval.py                                                  # 검색 평가
```

| 단계 | 방법 | LLM 호출 |
|---|---|---|
| 엔터티 연결 | 질문에서 CVE ID, ATT&CK ID, 그룹·소프트웨어·기법 이름과 별칭, 벤더 이름(ER 별칭 포함)을 찾음. 한국어 조사가 붙어도 인식 | 없음 |
| 그래프 확장 | 엔터티 종류별로 미리 정한 Cypher 질의로 1~2홉 이웃 조회 (LLM이 Cypher를 만들지 않아 엉뚱한 질의가 나가지 않음) | 없음 |
| 벡터 검색 | bge-m3(Ollama)로 질문을 임베딩해 `gold.chunk`(HNSW 인덱스)에서 상위 k개 | 없음 |
| 답변 | 그래프 사실과 문서만 근거로, 출처 ID를 달아 답하게 함 (Ollama `qwen2.5:7b`) | 1회 |

- 외부 API 없이 집 PC(RTX 4060)에서 전부 돌아갑니다. 폐쇄망에서도 같은 구성으로 쓸 수 있습니다.
- 질문 하나에 LLM을 한 번만 부르고, 같은 질문·같은 근거면 `ops.qa_log`에서 꺼냅니다.
- 근거는 그래프 사실 80줄, 문서 6~11개로 제한합니다. 시험 질문 12개의 프롬프트는 평균 약 5,400자(최대 약 9,300자)라 `num_ctx`를 8192로 늘렸습니다.
- 환경변수: `SECKG_LLM_MODEL`(기본 `qwen2.5:7b`), `SECKG_EMBED_MODEL`(기본 `bge-m3`), `OLLAMA_HOST`(기본 `http://localhost:11434`).
  `SECKG_LLM=claude`로 바꾸면 Claude API로 답합니다(`pip install anthropic`, `ant auth login` 또는 `ANTHROPIC_API_KEY` 필요).

검색 평가(`eval/questions.json`, 한국어 질문 12개):

| 지표 | 대체 임베더(`SECKG_EMBEDDER=hash`, 테스트 서버) | bge-m3 (Ollama, 집 PC, 경량 모드, 2026-12-27) |
|---|---|---|
| 엔터티 연결 정확도 | 6/6 | 6/6 |
| 근거 적중 (벡터만, 상위 6) | 1/11 | 8/11 |
| 근거 적중 (벡터 + 엔터티) | 5/11 | 10/11 |

답변 시험(집 PC, qwen2.5:7b, 2026-12-27): 질문 2개 중 하나가 중국어로 나왔고, 두 답변 모두 근거에 있던 CVE·그룹을 하나씩 빠뜨렸습니다.
그래서 한국어 질문에는 프롬프트 끝에 "한국어로만, 근거의 CVE·그룹을 빠짐없이, 모든 문장에 출처 ID" 지시를 붙였습니다(재측정 예정).

대체 임베더는 단어가 겹쳐야만 찾기 때문에 "다른 프로세스에 코드를 주입해 숨는 기법" 같은 한국어 바꿔 말하기를 영어 문서와 잇지 못합니다. 다국어 의미 임베딩(bge-m3)이 이 차이를 얼마나 메우는지가 측정할 포인트입니다.

## 다음 단계

1. 관계 추출: 정규식(CVE ID) 다음으로 NER 모델·LLM으로 제품명·기법 언급 추출
2. 제품 단위 이름 통합 (`vCenter Server` / `VMware vCenter Server`)
3. 답변 품질 평가: 질문별 기대 답과 출처 ID로 채점

## 데이터 출처와 라이선스

| 소스 | 위치 |
|---|---|
| MITRE ATT&CK (Enterprise, STIX 2.1) | github.com/mitre-attack/attack-stix-data |
| CISA KEV | github.com/cisagov/kev-data |
| CVE 레코드 (CVE JSON 5) | github.com/CVEProject/cvelistV5 |
