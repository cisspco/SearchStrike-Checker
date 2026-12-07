# SearchStrike IOC Snapshot — 2026-12-07 UTC

## 수집 상태
- 페치 성공: microsoft.com (검색 결과 0건), cloud.google.com (CORNFLAKE.V3 분석 — SearchStrike/EtherRAT와 무관한 별개 캠페인으로 확인)
- 페치 차단: unit42.paloaltonetworks.com/aeternum-blockchain-c2-analysis/ (신규 시도, Aeternum 블록체인 C2 분석), krcert.or.kr, boho.or.kr, asec.ahnlab.com, igloo.co.kr, sk-shieldus.com (한국 소스 5곳 재시도) — 전부 ENOTFOUND(샌드박스 아웃바운드 허용 목록 외 호스트)
- 한국 소스 접근 가능 여부: krcert.or.kr, boho.or.kr, asec.ahnlab.com, igloo.co.kr, sk-shieldus.com 전부 이번 실행에서도 ENOTFOUND로 접근 불가
- seed: 12 (해시 11 + RPC 1) / 검증: 65 (C2 53 + RPC 12) / 미검증: 0 / 검토 필요: 6

## 캠페인 개요
SearchStrike(= 2차 보도 기준 EtherRAT으로 통칭)는 Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan을 비롯해 IT 관리자/개발자가 흔히 쓰는 정상 유틸리티를 위장한 트로이목마 설치파일로 시작되며, `%LOCALAPPDATA%` 하위의 무작위 6자리 디렉터리에 node.exe를 드롭하고 HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트를 통해 블록체인 스마트컨트랙트에 숨겨진 주소를 `eth_call`로 조회하는 "EtherHiding" 기법을 사용합니다. 이번 실행에서는 변동 없음 — 전날(2026-12-06) 대비 캠페인 개요 동일.

**이번 실행 핵심 변화:** 신규 C2/해시/RPC 지표는 없습니다. 대신 `SearchStrike-Checker.ps1`을 직접 열어 현재 배열 내용을 `iocs/` 데이터와 라인 단위로 대조했고(라인 24-34), 과거 `SCRIPT-SYNC.md` 집계에서 `1rpc.io`가 "스크립트에 반영 필요한 RPC 호스트" 목록에서 누락되어 있었음을 발견했습니다(`iocs/rpc-endpoints.txt`에는 verified로 이미 등재되어 있었으나 스크립트 `$ETH_RPC_Hosts`에는 여전히 없음). 반영 대기 RPC 호스트 수를 6건→7건으로 정정했습니다(아래 "스크립트 반영 필요" 참고). WebSearch 5건은 기존에 이미 확인된 EtherRAT 2차 보도(LevelBlue SpiderLabs의 Tftpd64 위장 설치, Malwarebytes/Atos/Unit42/Elastic/dev.to의 EtherHiding 분석)만 재확인되었고 신규 후보는 없었습니다. cloud.google.com에서 처음 성공적으로 페치한 "Analyzing CORNFLAKE.V3 Backdoor" 글은 node.exe를 쓰지만 C2가 평문 HTTP(IP 159.69.3.151 등)로, 이더리움 RPC를 쓰지 않아 SearchStrike/EtherRAT와는 무관한 별개 캠페인(UNC5518)으로 확인되어 미채택했습니다. unit42.paloaltonetworks.com(Aeternum 로더의 Polygon RPC 기반 C2 분석, SearchStrike와 다른 패밀리지만 RPC 생태계 맥락 확인 목적으로 신규 시도)는 ENOTFOUND로 차단되어 본문을 확인하지 못했습니다.

## 공격자 C2 도메인 (차단 대상) (53)
전날과 동일 (신규 없음) — 전체 목록은 `iocs/domains.txt` 참고.

## 악용된 정상 인프라 — 블록체인 RPC (차단 금지, 헌팅 신호로만 사용) (13)
- 1rpc[.]io — 1RPC
- eth-mainnet.public.blastapi[.]io — Blast API
- eth.drpc[.]org — dRPC
- eth.llamarpc[.]com — LlamaNodes
- eth.merkle[.]io — Merkle
- ethereum-rpc.publicnode[.]com — PublicNode
- mainnet.blockpi.network — BlockPI
- mainnet.gateway.tenderly[.]co — Tenderly Gateway
- rpc.blastapi[.]io — Blast API
- rpc.drpc[.]io — dRPC
- rpc.flashbots[.]net — Flashbots Protect RPC
- rpc.mevblocker[.]io — MEV Blocker
- rpc.payload[.]de — Payload (⚠️ (미검증, alchemy.com 자체 페치는 차단되어 검색 스니펫 근거에 한정))

## 검토 필요 (6)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태로 Atos-TRC 부록 contract-event 표에 등장하나 실제 Microsoft 소유 인프라인지 파싱 오류인지 불명확. **절대 차단 금지**(합법적 microsoft.com 트래픽 차단 위험).
- advocacy.microsoft[.]com — 위와 동일한 이유로 검토 필요, **절대 차단 금지**.
- grabify[.]link — 경로 `/SEFKGU`로 피해자 IP 로깅에 악용된 것으로 보이는 공개 IP 로거 서비스. 공격자 소유도 RPC 제공업체도 아니라 3단계 분류에 깔끔히 들어가지 않음.
- hereusers.allsettled[.]net — 도메인 형태부터 RPC 인프라로 보이지 않으며 어떤 이더리움 RPC 제공업체와도 일치하지 않음.
- rpc.lokichain[.]io — "Lokichain"은 알려진 주요 이더리움 RPC/체인 제공업체가 아님.
- rpc.mevblock[.]io — 실제 서비스는 mevblocker.io/rpc.mevblocker.io(정상 제공업체로 확인됨) — 오탈자 또는 사칭 도메인 가능성.

## 파일 해시 (11)
### SHA-256
- 3abe9aa1b6a9f2f779f875773e077e0129e770e98fcbee60c0137f656f4fe82e — Tftpd64, 2026-03-09 — seed
- 3ddfcc93aefab5a671edb4c643a810b7a2a7b35629c27f3f68849cf390a26025 — Postman, 2026-02-17 — seed
- ab79d9ef9fddb880bbfc5e2587566884da9510988005f2737493cfc25437b8ba — WinDbg, 2026-03-10 — seed
- c03e9aade86079a2d4007b58e3b419dfe821bf64366fd3a9c3d04dd63b5e7779 — PsExec, 2026-03-10 — seed
- c3910810dc87e1a5993d4e4234fd3f94fa7ecf66735fd0396be73b2379aafabd — Tftpd64, 2026-02-23 — seed
- d6acbd0cf0c99c76c3f09f68792eabb843fd539ae42573ecdfeda63fa695dcd2 — Tftpd64, 2026-02-17 — seed
- e3df11e259647e00de5f6119fce20c07f551b4bb5b3c4da3fb07956c0c3d69ff — BgInfo, 2026-03-10 — seed
- eb2a4c6e88adc5b56dcb6a39bf749564d5b72fbb5ba2dc3c603ba183a99bccb4 — USMT, 2026-03-10 — seed
- ece54f2a68530222604014dd5b23520bb1729efe7ea15a822c1ea16556ed8257 — Tftpd64, 2026-03-10 — seed
- f88532089976d65463869a1ab5e8f050d8f3ee49501a5fa7883f80ac86b20a84 — RDCMan, 2026-03-10 — seed
- fc9da1e9c12930f1c324b4dee5918033a644d090a96f69ff3669711d4219158b — IntuneWinAppUtil, 2026-03-10 — seed

이번 실행에서 신규로 확보한 해시는 없음.

## 호스트 IOC · 행위
전날과 동일 — 변동 없음. `%LOCALAPPDATA%\<무작위 6자리>\` 하위 node.exe 드롭, HKCU/HKLM Run 키/16진수 서브키 지속성, `msiexec → cmd.exe → node.exe` 체인, 고엔트로피 페이로드 확장자(`.xml/.bak/.cfg/.bin/.ini` + 미반영 `.dat/.tmp`), `eth_call`(함수 셀렉터 `0x7d434425`) 기반 EtherHiding C2.

## 이번 실행 변경사항
- 신규 C2: 없음
- 신규 해시: 없음
- 승격(→검증): 없음
- 분류 변경: 없음
- 신규 보고서: 없음 (unit42.paloaltonetworks.com 신규 시도 차단, cloud.google.com의 CORNFLAKE.V3 글은 무관 캠페인으로 확인되어 미채택)
- 기타: `SCRIPT-SYNC.md`의 반영 대기 RPC 호스트 집계를 6건→7건으로 정정 (`1rpc.io` 누락분 추가, IOC 자체의 변경은 아님)

## 스크립트 반영 필요 (수작업)
2026-11-30 확보분이 아직 `SearchStrike-Checker.ps1`에 반영되지 않았습니다 (스크립트는 2026-10-11 커밋 이후 변경 없음 — 라인 24-34 직접 대조로 재확인):
- `$IOC_C2Domains`에 신규 도메인 43건 추가 (목록은 `SCRIPT-SYNC.md` 참고)
- `$ETH_RPC_Hosts`에 신규 호스트 **7건** 추가 (`1rpc.io`, `eth-mainnet.public.blastapi.io`, `eth.drpc.org`, `eth.merkle.io`, `ethereum-rpc.publicnode.com`, `mainnet.gateway.tenderly.co`, `rpc.mevblocker.io`) — 기존 기재는 `1rpc.io`가 누락된 6건이었음, 이번 실행에서 정정
- 라인 141 `$exts` 배열에 `'*.dat'`, `'*.tmp'` 추가 검토
- `svchost.log` 하드코딩 로그 파일명에 대한 전용 탐지 체크 추가 검토

## 차단 운영 포맷 (복붙용)

### Domain blocklist (un-defanged, one per line — attacker C2 only)
```
9jaarenaxtra.com
aabstone.com
ahdaratlegalservices.com
ameenafshin.com
apparatus-contributions-understood-accommodation.trycloudflare.com
api-gateway-prod.com
api-gateway-softupdate.io
appstartlabs.com
aurineuroth.com
bdstop.net
bermanlawrsk.com
cerumo.shop
chjunhao.com
dealing-economics-enrollment-firms.trycloudflare.com
depot-reunion-listings-targets.trycloudflare.com
dreambigworkharddomore.com
egyptinfo.shop
euclidrent.com
extended-king-tone-polar.trycloudflare.com
fastgamesltd.club
fluxnet.life
gateway001kir.com
hayesmed.com
imported-spread-amplifier-chemicals.trycloudflare.com
jariosos.com
johnguava.com
justtalken.com
lepaniermagic.com
logevents.club
luminer.work
mastluner.club
mbml-writer-info.info
mebeliotmasiv.com
microsoft-tools.com
millersteel.digital
mmdis-worls.com
mymexico.social
o-parana.com
okhash.org
palshona.com
permission-resident-lots-ebooks.trycloudflare.com
peterson-assets-visible-secrets.trycloudflare.com
regancontrols.com
salinasrent.com
sistemablackatz.com
sjrhs.org
solidactivate.com
sslgateway001.com
terminal-labels-fan-witness.trycloudflare.com
tokio-sallys.net
twicegrand.com
waygatterol002.com
wpuadmin.shop
```

## 출처
- [Microsoft Security Blog 검색](https://www.microsoft.com/en-us/security/blog/?s=SearchStrike+EtherRAT) — 2026-12-07 — fetched (결과 0건)
- [Analyzing CORNFLAKE.V3 Backdoor](https://cloud.google.com/blog/topics/threat-intelligence/analyzing-cornflake-v3-backdoor) — 2026-12-07 — fetched (무관 캠페인, 미채택)
- [Aeternum: Blockchain-based C2 Analysis](https://unit42.paloaltonetworks.com/aeternum-blockchain-c2-analysis/) — blocked (ENOTFOUND, 신규 시도)
- krcert.or.kr / boho.or.kr / asec.ahnlab.com / igloo.co.kr / sk-shieldus.com — blocked (ENOTFOUND)
- 기존 시드 11 SHA-256 해시, 53 C2 도메인, 12 RPC 호스트(2026-11-30 Atos-TRC 부록 경유 verified) — 이전 실행 기록 참고
