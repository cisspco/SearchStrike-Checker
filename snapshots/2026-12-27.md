# SearchStrike IOC Snapshot — 2026-12-27 UTC

## 수집 상태
- 페치 성공: `github.com/Atos-TRC/etherrat-appendixes` (WebFetch가 아닌 git 익명 클론으로 직접 저장소 전체를 받아 재확인 — atos.net 원문 WebFetch는 이번에도 ENOTFOUND로 차단되었으나 저장소 자체는 공개 저장소로 git 프록시가 익명 clone을 서빙해 성공), microsoft.com/en-us/security/blog/2026/03/03 (signed-malware-impersonating-workplace-apps-deploys-rmm-backdoors — 전혀 무관한 별개 캠페인, TrustConnect/ScreenConnect 피싱, EtherRAT/SearchStrike 언급 없음, IOC 미채택)
- 페치 차단: atos.net(원문 랜딩페이지), gbhackers.com, www.malwarebytes.com, dev.to, www.krcert.or.kr, www.boho.or.kr, asec.ahnlab.com (전부 ENOTFOUND)
- 한국 소스 접근 가능 여부: krcert.or.kr / boho.or.kr / asec.ahnlab.com 3곳 재시도, 전부 ENOTFOUND로 접근 불가 유지(igloo.co.kr, sk-shieldus.com은 이번 실행 cap 소진으로 미시도). 2026-12-20부터 연속 8회 실행 모두 한국 소스 전체 접근 불가.
- seed: 12 (해시 11 + RPC 1) / 검증: 70 (C2 58 + RPC 12) / 미검증: 3 / 검토 필요: 6

## 캠페인 개요
SearchStrike(= 2차 보도 기준 EtherRAT으로 통칭 — `.ps1` 배너 자체가 "Operation SearchStrike"이며 공개된 벤더 보고서는 전부 EtherRAT 명칭만 사용함)는 Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan을 비롯한 IT 관리자/개발자용 정상 유틸리티를 위장한 트로이목마 설치파일로 시작되며, `%LOCALAPPDATA%` 하위 무작위 6자리 디렉터리에 node.exe를 드롭하고 HKCU/HKLM Run 키 및 16진수 이름 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트로 스마트컨트랙트를 `eth_call`(셀렉터 `0x7d434425`) 조회하는 "EtherHiding" 기법을 사용합니다. 캠페인 개요 자체는 전일(2026-12-26) 대비 동일합니다.

**이번 실행 핵심 변화:** 확정된 신규 C2/해시/RPC 호스트는 없습니다. 다만 이번 실행에서 수집 방식을 한 단계 보강했습니다 — `github.com/Atos-TRC/etherrat-appendixes`가 **실제로 존재하는 공개 저장소**임을 WebSearch가 아닌 `add_repo` + git 익명 clone으로 직접 확인했습니다(atos.net 원문과 WebFetch 경로는 여전히 차단되어 있어, 과거 실행 기록의 "GitHub 미러로 성공 페치"라는 표현은 이 저장소를 가리킨 것으로 보이며 이번 실행에서 그 경로를 재현해 신뢰도를 재확인했습니다). 저장소의 `IoCs/domains.csv`(고유 호스트 62건, IP 5건 포함), `IoCs/eth_rpc_endpoints.csv`(9건), `IoCs/malicious_github_repos.csv`(42건, 위장 대상 도구 39종 — 8종 시드 중 WinDbg/PsExec/BgInfo만 겹침), `IoCs/wallets_and_contracts.csv`, `IoCs/ttps.csv`를 기존 `iocs/` 데이터와 항목 단위로 전수 diff했으며, (a) 도메인/RPC/검토대상 호스트는 기존 보유분과 완전히 일치(`mymexico.socia`는 CSV 자체의 오탈자 변종으로 실제 신규 호스트 아님), (b) 위장 GitHub 저장소 도구명 39종은 2026-11-30에 이미 발견되어 `SCRIPT-SYNC.md`에 "해시 미확보, 배열 반영 불가" 상태로 정확히 기록되어 있음을 재확인했습니다(저장소 마지막 커밋 2026-04-16, 신규 커밋 없음). 신규로 확정된 항목은 없습니다. Microsoft 블로그 1건을 새로 페치했으나 TrustConnect/ScreenConnect를 사용하는 전혀 다른 피싱 캠페인이라 채택하지 않았습니다. 한국 소스는 이번에도 전부 접근 불가였습니다.

## 공격자 C2 도메인 (차단 대상) (58)
전체 목록은 `iocs/domains.txt` 참고. 이번 실행 신규: 없음.

## 악용된 정상 인프라 — 블록체인 RPC (차단 금지, 헌팅 신호로만 사용) (13)
- 1rpc[.]io — 1RPC
- eth-mainnet.public.blastapi[.]io — Blast API
- eth.drpc[.]org — dRPC
- eth.llamarpc[.]com — LlamaNodes
- eth.merkle[.]io — Merkle
- ethereum-rpc.publicnode[.]com — PublicNode
- mainnet.blockpi[.]network — BlockPI
- mainnet.gateway.tenderly[.]co — Tenderly Gateway
- rpc.blastapi[.]io — Blast API
- rpc.drpc[.]io — dRPC
- rpc.flashbots[.]net — Flashbots Protect RPC
- rpc.mevblocker[.]io — MEV Blocker
- rpc.payload[.]de — Payload

## 검토 필요 (6)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태로 Atos-TRC 부록 contract-event 표에 등장(이번 재확인에서도 동일), 실제 Microsoft 소유 인프라인지 파싱 오류인지 불명확. **절대 차단 금지**(합법적 microsoft.com 트래픽 차단 위험).
- advocacy.microsoft[.]com — 위와 동일한 이유로 검토 필요, **절대 차단 금지**.
- grabify[.]link — 경로 `/SEFKGU`로 피해자 IP 로깅에 악용된 것으로 보이는 공개 IP 로거 서비스(이번 재확인에서도 동일 경로/쿼리스트링 변형 재확인). 공격자 소유도 RPC 제공업체도 아니라 3단계 분류에 깔끔히 들어가지 않음.
- hereusers.allsettled[.]net — `.ps1`의 `$ETH_RPC_Hosts` 시드 배열에 있으나 도메인 형태부터 RPC 인프라로 보이지 않으며 어떤 이더리움 RPC 제공업체와도 일치하지 않음.
- rpc.lokichain[.]io — `.ps1` 시드 배열에 있으나 "Lokichain"은 알려진 주요 이더리움 RPC/체인 제공업체가 아님.
- rpc.mevblock[.]io — `.ps1` 시드 배열에 있으나 실제 서비스는 mevblocker.io/rpc.mevblocker.io(정상 제공업체로 확인됨) — 오탈자 또는 사칭 도메인 가능성.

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

## 미검증 후보 도메인 (3) ⚠️ (미검증)
- ager-stp[.]org — abuse.ch ThreatFox `js.ether_rat` 태그, 스니펫 기준 최초 관측 2026-05-19 — ThreatFox 본사이트 페치 차단으로 본문 미확인 (2026-12-21 최초 발견, 이번 실행 변동 없음)
- brand-physics-aerial-companion.trycloudflare[.]com — 위와 동일 출처/사유
- rubysen[.]com — 위와 동일 출처/사유

**주의:** 위 3건은 `iocs/domains.txt`(차단 목록)가 아닌 `iocs/unverified-domains.txt`에만 들어 있으며, ThreatFox 원문 또는 다른 독립 출처로 확인되기 전까지 방화벽 차단에 사용해서는 안 됩니다.

## 호스트 IOC · 행위
`%LOCALAPPDATA%\<무작위 6자리>\` 하위 node.exe 드롭(확장자 없는 무작위 문자열로 리네임), HKCU/HKLM Run 키/16진수 서브키 지속성, `msiexec → cmd.exe → node.exe` 체인(MSI CustomAction Type 1250, 시퀀스 4001, `start /min cmd /c call`로 숨김 재실행), 고엔트로피 페이로드 확장자(`.xml/.bak/.cfg/.bin/.ini` + 미반영 `.dat/.tmp`), `svchost.log` 하드코딩 로그 파일명, `eth_call`(함수 셀렉터 `0x7d434425`) 기반 EtherHiding C2, 60초 간격 폴링(setInterval), Node.js v18.17.0/v20.10.0 nodejs.org에서 다운로드, Stage 3 OBFuscator.io 난독화, PowerShell 화면 캡처/정찰 활동, bitsadmin/tar 명령어 빈 문자열 분할을 통한 키워드 탐지 우회(T1027.010).

## 이번 실행 변경사항
- 신규 C2: 없음
- 신규 해시: 없음
- 승격(→검증): 없음
- 분류 변경: 없음
- 신규 보고서: microsoft.com "Signed malware impersonating workplace apps deploys RMM backdoors" (2026-03-03) — EtherRAT/SearchStrike와 무관한 별개 캠페인(TrustConnect/ScreenConnect 피싱)으로 확인되어 IOC 미채택, 참고용으로만 `출처`에 기록. 추가로 `github.com/Atos-TRC/etherrat-appendixes`가 실제 존재하는 공개 저장소임을 git clone으로 직접 확인(출처 신뢰도 재확인, 신규 IOC 아님).

## 스크립트 반영 필요 (수작업)
2026-11-30, 2026-12-10, 2026-12-19 확보분이 아직 `SearchStrike-Checker.ps1`에 반영되지 않았습니다 (스크립트는 2026-10-22 시드 커밋 이후 변경 없음). 상세 목록은 `SCRIPT-SYNC.md` 참고:
- IP 기반 C2 5건에 대한 검사 로직 자체가 스크립트에 없음 (`$IOC_C2IPs` 배열 신규 검토 필요)
- `$IOC_C2Domains`에 신규 도메인 43건 추가
- `$ETH_RPC_Hosts`에 신규 호스트 7건 추가
- 라인 141 `$exts` 배열에 `'*.dat'`, `'*.tmp'` 추가 검토
- `svchost.log` 하드코딩 로그 파일명에 대한 전용 탐지 체크 추가 검토
- bitsadmin/tar 명령어가 빈 문자열로 분할되어 실행되는 패턴에 대한 커맨드라인 탐지 로직 추가 검토 (T1027.010)
- 위장 GitHub 저장소로 유포되는 추가 도구명 39종(해시 미확보로 `$IOC_Hashes` 배열에는 아직 반영 불가 — 샘플 공개 시 우선 확인 대상): Kusto Explorer, Windows ADK, AppLocker, Autologon, AzCopy, BarTender, Beyond Compare, Bitvise SSH Client, Autoruns, Process Monitor, Dameware, DebugView, Delprof2, LEAP Desktop, NSSM, FSLogix, ScreenConnect Client, IIS Crypto, KDiff3, Windows LAPS, PCmover, PaperPort, ProcDump, PRTG Network Monitor, PsTools, Profwiz, Process Explorer, HTTP Debugger, RSAT, SafeNet Authentication Client, SuperPuTTY, SecureCRT, Sysmon, RAMMap, TCPView, Tera Term, Disk2vhd, VMware Tools, Transwiz
- (참고) 미검증 도메인 3건(ager-stp.org 등)은 확인 전이므로 스크립트 반영 대상 아님 — 검증 후 재검토

## 차단 운영 포맷 (복붙용)

### Domain blocklist (un-defanged, one per line — attacker C2 only)
```
135.125.255.55
173.249.8.102
193.233.126.94
91.215.85.42
91.221.190.12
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
- [Atos-TRC/etherrat-appendixes (GitHub, 공개 저장소 — git 익명 clone으로 직접 확인)](https://github.com/Atos-TRC/etherrat-appendixes) — 마지막 커밋 2026-04-16 — fetched (전체 재확인, 신규 없음)
- [Microsoft — Signed malware impersonating workplace apps deploys RMM backdoors](https://www.microsoft.com/en-us/security/blog/2026/03/03/signed-malware-impersonating-workplace-apps-deploys-rmm-backdoors/) — 2026-03-03 — fetched (EtherRAT/SearchStrike 무관, 미채택)
- [Atos CyberShield — EtherRAT distribution spoofing administrative tools via GitHub facades](https://atos.net/en/lp/cybershield/etherrat-distribution-spoofing-administrative-tools-via-github-facades) — blocked (ENOTFOUND)
- gbhackers.com/ethereum-based-etherrat — blocked (ENOTFOUND)
- www.malwarebytes.com/blog/threat-intel — blocked (ENOTFOUND)
- dev.to (EtherRAT 분석 아티클) — blocked (ENOTFOUND)
- www.krcert.or.kr — blocked (ENOTFOUND)
- www.boho.or.kr — blocked (ENOTFOUND)
- asec.ahnlab.com — blocked (ENOTFOUND)
- 기존 시드 11 SHA-256 해시, 58 C2 도메인 + IP 5건, RPC 호스트 13건, 미검증 도메인 3건 — 이전 실행 기록 참고
