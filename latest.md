# SearchStrike IOC Snapshot — 2026-12-10 UTC

## 수집 상태
- 페치 성공: microsoft.com (검색 결과 0건), cloud.google.com (threat-intelligence 블로그 최신 글 목록 — SearchStrike/EtherRAT 관련 게시물 없음), github.com/Atos-TRC/EtherRAT-appendixes (재확인 — IP 기반 C2 5건을 처음으로 iocs에 반영)
- 페치 차단: krcert.or.kr, boho.or.kr, asec.ahnlab.com, igloo.co.kr, sk-shieldus.com — 전부 ENOTFOUND(샌드박스 아웃바운드 허용 목록 외 호스트)
- 한국 소스 접근 가능 여부: krcert.or.kr, boho.or.kr, asec.ahnlab.com, igloo.co.kr, sk-shieldus.com 5곳 전부 이번 실행에서도 ENOTFOUND로 접근 불가 (연속 수십 회째 동일 결과)
- seed: 12 (해시 11 + RPC 1) / 검증: 70 (C2 58 + RPC 12) / 미검증: 0 / 검토 필요: 6

## 캠페인 개요
SearchStrike(= 2차 보도 기준 EtherRAT으로 통칭)는 Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan을 비롯해 IT 관리자/개발자가 흔히 쓰는 정상 유틸리티를 위장한 트로이목마 설치파일로 시작되며, `%LOCALAPPDATA%` 하위의 무작위 6자리 디렉터리에 node.exe를 드롭하고 HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트를 통해 블록체인 스마트컨트랙트에 숨겨진 주소를 `eth_call`로 조회하는 "EtherHiding" 기법을 사용합니다. 캠페인 개요 자체는 전날(2026-12-09) 대비 동일합니다.

**이번 실행 핵심 변화:** `github.com/Atos-TRC/EtherRAT-appendixes`의 "Domains found in EtherRAT contract events" 표를 다시 살펴보던 중, 과거 여러 실행의 보고서 서술("C2 도메인 44건 — IP 기반 5건 포함")에도 불구하고 그 IP 5건이 실제로는 `iocs/` 파일이나 스크립트 어디에도 반영되지 않았던 것을 발견했습니다(grep으로 확인). 해당 IP 5건(91.215.85.42:3000, 91.221.190.12, 135.125.255.55, 173.249.8.102, 193.233.126.94)을 이번에 처음 `iocs/domains.txt`에 공격자 C2로 추가했습니다 — 동일 표에서 도메인과 함께 EtherRAT 컨트랙트 이벤트로 발견된 호스트이므로 SearchStrike 특유의 지표로 간주합니다. 그 외 도메인 53건·RPC 호스트 9건은 기존 데이터와 전부 일치해 추가 채택 항목이 없었습니다. `rpc.payload.de`는 이번 재페치에서 명시적으로 재확인되어 기존 ⚠️(미검증) 표기를 해제하고 검증 완료로 승격했습니다. microsoft.com(검색 결과 0건)과 cloud.google.com(threat-intelligence 블로그 최신 글 목록 — Agentic Threat Activity, ARMORY CASTLE, COLD RELIC, LLMJacking, XCPE Botnet 등 전부 SearchStrike/EtherRAT와 무관) 페치에는 성공했으나 관련 게시물이 없었습니다. WebSearch 5건에서도 기존에 이미 확보한 보도(vpncentral.com, scworld.com, malwarebytes.com, Atos 자체 블로그, elastic.co EtherHiding 탐지 룰)만 재확인되었고, 전부 이전 실행에서 페치가 ENOTFOUND로 차단된 바 있는 호스트라 이번에는 재시도하지 않았습니다. 한국 소스 5곳은 이번에도 전부 접근 불가했습니다.

## 공격자 C2 도메인/IP (차단 대상) (58)
전체 목록은 `iocs/domains.txt` 참고. 이번 실행 신규: IP 5건(아래 "이번 실행 변경사항" 참고).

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
- rpc.payload[.]de — Payload (이번 실행에서 github.com/Atos-TRC/EtherRAT-appendixes 재페치로 재확인 — ⚠️ 미검증 표기 해제, 검증 완료)

## 검토 필요 (6)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태로 Atos-TRC 부록 contract-event 표에 등장(이번 재페치에서도 동일하게 재확인)하나 실제 Microsoft 소유 인프라인지 파싱 오류인지 불명확. **절대 차단 금지**(합법적 microsoft.com 트래픽 차단 위험).
- advocacy.microsoft[.]com — 위와 동일한 이유로 검토 필요, **절대 차단 금지**.
- grabify[.]link — 경로 `/SEFKGU`로 피해자 IP 로깅에 악용된 것으로 보이는 공개 IP 로거 서비스(이번 재페치에서도 동일 경로로 재확인). 공격자 소유도 RPC 제공업체도 아니라 3단계 분류에 깔끔히 들어가지 않음.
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

이번 실행에서 신규로 확보한 해시는 없음. (Atos-TRC 부록의 37개 위장 GitHub 저장소 목록에도 해시가 제공된 항목은 여전히 없음.)

## 호스트 IOC · 행위
전날과 동일 — 변동 없음. `%LOCALAPPDATA%\<무작위 6자리>\` 하위 node.exe 드롭, HKCU/HKLM Run 키/16진수 서브키 지속성, `msiexec → cmd.exe → node.exe` 체인, 고엔트로피 페이로드 확장자(`.xml/.bak/.cfg/.bin/.ini` + 미반영 `.dat/.tmp`), `eth_call`(함수 셀렉터 `0x7d434425`) 기반 EtherHiding C2.

## 이번 실행 변경사항
- 신규 C2: 5건 — IP 주소 91.215.85.42(포트 3000으로 관찰됨), 91.221.190.12, 135.125.255.55, 173.249.8.102, 193.233.126.94 (github.com/Atos-TRC/EtherRAT-appendixes 재페치의 EtherRAT 컨트랙트 이벤트 표에서 처음 정식 반영 — 과거 보고서가 "IP 기반 5건 포함"이라고 서술은 했으나 실제로는 iocs 파일에 누락되어 있었음)
- 신규 해시: 없음
- 승격(→검증): rpc.payload.de (⚠️ 미검증 → 검증 완료, 동일 소스 재페치로 재확인)
- 분류 변경: 없음
- 신규 보고서: 없음 (github.com/Atos-TRC/EtherRAT-appendixes 재페치는 성공했으나 도메인/RPC 데이터는 기존과 전부 중복, IP 5건만 처음으로 정식 반영됨)

## 스크립트 반영 필요 (수작업)
2026-11-30 확보분과 오늘 신규 발견분이 아직 `SearchStrike-Checker.ps1`에 반영되지 않았습니다 (스크립트는 2026-10-11 커밋 이후 변경 없음):
- **(신규, 2026-12-10)** IP 기반 C2 5건에 대한 검사 로직 자체가 스크립트에 없음. `$IOC_C2IPs` 배열과 활성 네트워크 연결 원격 주소 대조 로직 신규 추가 검토 필요 (목록은 `SCRIPT-SYNC.md` 참고)
- `$IOC_C2Domains`에 신규 도메인 43건 추가 (목록은 `SCRIPT-SYNC.md` 참고)
- `$ETH_RPC_Hosts`에 신규 호스트 7건 추가 (`1rpc.io`, `eth-mainnet.public.blastapi.io`, `eth.drpc.org`, `eth.merkle.io`, `ethereum-rpc.publicnode.com`, `mainnet.gateway.tenderly.co`, `rpc.mevblocker.io`)
- 라인 141 `$exts` 배열에 `'*.dat'`, `'*.tmp'` 추가 검토
- `svchost.log` 하드코딩 로그 파일명에 대한 전용 탐지 체크 추가 검토

## 차단 운영 포맷 (복붙용)

### Domain blocklist (un-defanged, one per line — attacker C2 only)
```
91.215.85.42
91.221.190.12
135.125.255.55
173.249.8.102
193.233.126.94
9jaarenaxtra.com
aabstone.com
ahdaratlegalservices.com
ameenafshin.com
api-gateway-prod.com
api-gateway-softupdate.io
apparatus-contributions-understood-accommodation.trycloudflare.com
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
- [Microsoft Security Blog 검색](https://www.microsoft.com/en-us/security/blog/?s=SearchStrike+EtherRAT) — 2026-12-10 — fetched (결과 0건)
- [Google Cloud Threat Intelligence 블로그](https://cloud.google.com/blog/topics/threat-intelligence/) — 2026-12-10 — fetched (관련 게시물 없음)
- [Atos-TRC/EtherRAT-appendixes (GitHub)](https://github.com/Atos-TRC/EtherRAT-appendixes) — 2026-12-10 — fetched (IP 기반 C2 5건 최초 정식 반영, rpc.payload.de 검증 승격)
- krcert.or.kr / boho.or.kr / asec.ahnlab.com / igloo.co.kr / sk-shieldus.com — blocked (ENOTFOUND)
- 기존 시드 11 SHA-256 해시, 53 C2 도메인, 13 RPC 호스트(2026-11-30 Atos-TRC 부록 경유 verified) — 이전 실행 기록 참고
