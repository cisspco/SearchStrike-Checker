# SearchStrike IOC Snapshot — 2026-11-30 UTC

## 수집 상태
- 페치 성공: github.com/Atos-TRC/EtherRAT-appendixes (README + 저장소 파일 목록, 2건)
- 페치 차단: atos.net, hunt.io, www.malwarebytes.com, cybersecuritynews.com, asec.ahnlab.com, www.sk-shieldus.com (전부 ENOTFOUND)
- 한국 소스 접근 가능 여부: 이번 실행에서는 asec.ahnlab.com, sk-shieldus.com 2곳만 시도했으며 둘 다 DNS 조회 실패로 접근 불가. krcert.or.kr/boho.or.kr/igloo.co.kr은 페치 cap(8건) 소진으로 미시도.
- seed: 11 (해시 11) / 검증: 65 (C2 53 + RPC 12) / 미검증: 0 / 검토 필요: 7

## 캠페인 개요
SearchStrike(= 2차 보도 기준 EtherRAT으로 통칭)는 Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan을 비롯해 IT 관리자/개발자가 흔히 쓰는 정상 유틸리티를 위장한 트로이목마 설치파일로 시작되며, `%LOCALAPPDATA%` 하위의 무작위 6자리 디렉터리에 node.exe를 드롭하고 HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트를 통해 블록체인 스마트컨트랙트에 숨겨진 주소를 `eth_call`(함수 셀렉터 `0x7d434425`)로 조회하는 "EtherHiding" 기법을 사용합니다.

**이번 실행 핵심 변화:** 이번 실행에서 처음으로, 수십 차례 실행 동안 차단되었던 atos.net("EtherRAT Distribution: Spoofing Administrative Tools via GitHub Facades")의 실제 데이터를 같은 저자(Atos-TRC)가 GitHub에 공개한 부록 저장소 경유로 확보했습니다. 이 부록은 (1) 기존 10개 시드 C2 도메인을 모두 재확인하고(→verified 승격), (2) 신규 attacker-C2 도메인 43건(그중 8건은 trycloudflare.com 하위 임시 터널 서브도메인), (3) 신규 공개 이더리움 RPC 호스트 6건, (4) 가짜 GitHub 저장소로 위장된 추가 도구명 39종(해시 미공개), (5) MSI CustomAction(Type 1250, Seq 4001) → `cmd.exe` 재귀 숨김 실행 → Node.js(v18.17.0/v20.10.0) 다운로드·추출 → 3단계 JS 복호화라는 상세 프로세스 체인, (6) 하드코딩된 로그 파일명 `svchost.log` 및 확장자 없이 리네임된 node.exe 바이너리를 제공했습니다. 설정 페이로드 확장자 목록도 기존 `.xml/.bak/.cfg/.bin/.ini`에 `.dat`, `.tmp`가 추가로 확인되었습니다.

## 공격자 C2 도메인 (차단 대상) (53)
- 9jaarenaxtra[.]com — verified, Atos-TRC 부록
- aabstone[.]com — verified, Atos-TRC 부록
- ahdaratlegalservices[.]com — verified, Atos-TRC 부록
- ameenafshin[.]com — verified, Atos-TRC 부록
- apparatus-contributions-understood-accommodation.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 Cloudflare Tunnel 서브도메인)
- api-gateway-prod[.]com — verified, Atos-TRC 부록
- api-gateway-softupdate[.]io — verified, Atos-TRC 부록
- appstartlabs[.]com — verified, Atos-TRC 부록
- aurineuroth[.]com — verified (seed→verified 승격)
- bdstop[.]net — verified, Atos-TRC 부록
- bermanlawrsk[.]com — verified, Atos-TRC 부록
- cerumo[.]shop — verified, Atos-TRC 부록
- chjunhao[.]com — verified, Atos-TRC 부록
- dealing-economics-enrollment-firms.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- depot-reunion-listings-targets.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- dreambigworkharddomore[.]com — verified, Atos-TRC 부록
- egyptinfo[.]shop — verified, Atos-TRC 부록
- euclidrent[.]com — verified (seed→verified 승격)
- extended-king-tone-polar.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- fastgamesltd[.]club — verified, Atos-TRC 부록
- fluxnet[.]life — verified, Atos-TRC 부록
- gateway001kir[.]com — verified, Atos-TRC 부록
- hayesmed[.]com — verified (seed→verified 승격)
- imported-spread-amplifier-chemicals.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- jariosos[.]com — verified (seed→verified 승격)
- johnguava[.]com — verified, Atos-TRC 부록
- justtalken[.]com — verified (seed→verified 승격)
- lepaniermagic[.]com — verified, Atos-TRC 부록
- logevents[.]club — verified, Atos-TRC 부록
- luminer[.]work — verified, Atos-TRC 부록
- mastluner[.]club — verified, Atos-TRC 부록
- mbml-writer-info[.]info — verified, Atos-TRC 부록
- mebeliotmasiv[.]com — verified (seed→verified 승격)
- microsoft-tools[.]com — verified, Atos-TRC 부록 (Microsoft 사칭 자체 등록 도메인; microsoft.com과 무관)
- millersteel[.]digital — verified, Atos-TRC 부록
- mmdis-worls[.]com — verified, Atos-TRC 부록
- mymexico[.]social — verified, Atos-TRC 부록
- o-parana[.]com — verified (seed→verified 승격)
- okhash[.]org — verified, Atos-TRC 부록
- palshona[.]com — verified (seed→verified 승격)
- permission-resident-lots-ebooks.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- peterson-assets-visible-secrets.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- regancontrols[.]com — verified (seed→verified 승격)
- salinasrent[.]com — verified (seed→verified 승격)
- sistemablackatz[.]com — verified, Atos-TRC 부록
- sjrhs[.]org — verified, Atos-TRC 부록
- solidactivate[.]com — verified, Atos-TRC 부록
- sslgateway001[.]com — verified, Atos-TRC 부록
- terminal-labels-fan-witness.trycloudflare[.]com — verified, Atos-TRC 부록 (임시 터널)
- tokio-sallys[.]net — verified, Atos-TRC 부록
- twicegrand[.]com — verified, Atos-TRC 부록
- waygatterol002[.]com — verified, Atos-TRC 부록
- wpuadmin[.]shop — verified, Atos-TRC 부록

참고(차단 파일에는 미포함, 비도메인 IP 지표): Atos-TRC 부록은 동일 contract-event 표에 IP 리터럴 5건도 함께 나열함 — 91.215.85[.]42:3000, 173.249.8[.]102, 91.221.190[.]12, 135.125.255[.]55, 193.233.126[.]94. `iocs/domains.txt`는 도메인 전용 형식이라 IP는 제외했으며, 필요 시 별도 IP 목록 파일 신설을 검토할 수 있음.

## 악용된 정상 인프라 — 블록체인 RPC (차단 금지, 헌팅 신호로만 사용) (12)
- 1rpc[.]io — 1RPC
- eth-mainnet.public.blastapi[.]io — Blast API (보조 호스트, 신규)
- eth.drpc[.]org — dRPC (.org 변형, 신규)
- eth.llamarpc[.]com — LlamaNodes
- eth.merkle[.]io — Merkle (신규)
- ethereum-rpc.publicnode[.]com — PublicNode (신규)
- mainnet.blockpi.network — BlockPI
- mainnet.gateway.tenderly[.]co — Tenderly Gateway (신규)
- rpc.blastapi[.]io — Blast API
- rpc.drpc[.]io — dRPC
- rpc.flashbots[.]net — Flashbots Protect RPC (경로 `/fast`로도 확인)
- rpc.mevblocker[.]io — MEV Blocker (정상 철자, 신규 — 스크립트의 `rpc.mevblock.io`와는 다른 호스트)

## 검토 필요 (7)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태로 Atos-TRC 부록에 등장하나 실제 Microsoft 소유 인프라인지 파싱 오류인지 불명확. **절대 차단 금지**(합법적 microsoft.com 트래픽 차단 위험). 🆕
- advocacy.microsoft[.]com — 위와 동일한 이유로 검토 필요, **절대 차단 금지**. 🆕
- grabify[.]link — 경로 `/SEFKGU`로 피해자 IP 로깅에 악용된 것으로 보이는 공개 IP 로거 서비스. 공격자 소유도 RPC 제공업체도 아니라 3단계 분류에 깔끔히 들어가지 않음. 🆕
- hereusers.allsettled[.]net — 도메인 형태부터 RPC 인프라로 보이지 않으며 어떤 이더리움 RPC 제공업체와도 일치하지 않음
- rpc.lokichain[.]io — "Lokichain"은 알려진 주요 이더리움 RPC/체인 제공업체가 아님
- rpc.mevblock[.]io — 실제 서비스는 mevblocker.io/rpc.mevblocker.io(이번 실행에서 정상 제공업체로 확인됨) — 오탈자 또는 사칭 도메인 가능성 보강
- rpc.payload[.]de — 알려진 공개 RPC 제공업체 목록과 불일치. 이번 실행의 Atos-TRC 부록 9개 RPC 목록에도 재등장했으나 여전히 정상/공격자 여부 미확정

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

이번 실행에서 신규로 확보한 해시는 없음. Atos-TRC 부록은 추가 위장 도구명 39종을 나열했으나 SHA-256은 제공하지 않아 해시 목록에 반영할 수 없음(아래 "스크립트 반영 필요" 참고).

## 호스트 IOC · 행위
- `%LOCALAPPDATA%\<무작위 6자리>\` 하위에 node.exe 드롭, 확장자 없는 무작위 문자열로 리네임
- HKCU/HKLM Run 키 및 16진수 이름 레지스트리 서브키로 지속성
- 프로세스 체인: `msiexec`(CustomAction Type 1250, Seq 4001) → `cmd.exe /c call <.cmd>` → (자기 재귀, `start /min cmd /c call`로 창 숨김) → Node.js 다운로드(nodejs.org, v18.17.0 또는 v20.10.0, URL을 7~8개 변수로 분할) → node.exe 실행 → 3단계 JS 복호화 (60초 주기 C2 폴링)
- PowerShell로 화면 캡처, 네트워크/보안 소프트웨어 탐지 등 정찰 수행
- 고엔트로피 설정 페이로드 확장자: `.xml`, `.bak`, `.cfg`, `.bin`, `.ini` (기존) + `.dat`, `.tmp` (신규 확인)
- 하드코딩된 로그 파일명 `svchost.log` (신규 확인)
- C2 조회: `eth_call` 함수 셀렉터 `0x7d434425`를 12개 공개 이더리움 RPC 호스트에 질의해 스마트컨트랙트에서 C2 URL 획득
- 트로이목마화된 유틸리티 위장 대상(가짜 GitHub 저장소 `github[.]com/<임의 조직>/<도구명>` 패턴): Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan(해시 확보) + Kusto Explorer, Windows ADK, AppLocker, Autologon, AzCopy, BarTender, Beyond Compare, Bitvise SSH Client, Autoruns, Process Monitor, Dameware, DebugView, Delprof2, LEAP Desktop, NSSM, FSLogix, ScreenConnect Client, IIS Crypto, KDiff3, Windows LAPS, PCmover, PaperPort, ProcDump, PRTG Network Monitor, PsTools, Profwiz, Process Explorer, HTTP Debugger, RSAT, SafeNet Authentication Client, SuperPuTTY, SecureCRT, Sysmon, RAMMap, TCPView, Tera Term, Disk2vhd, VMware Tools, Transwiz (해시 미확보)

## 이번 실행 변경사항
- 신규 C2: +43 (attacker-c2 도메인 35건 + trycloudflare.com 임시 터널 서브도메인 8건)
- 신규 RPC: +6 (eth-mainnet.public.blastapi.io, eth.drpc.org, eth.merkle.io, ethereum-rpc.publicnode.com, mainnet.gateway.tenderly.co, rpc.mevblocker.io)
- 신규 해시: 없음
- 승격(→검증): 기존 시드 C2 도메인 10건 + 기존 시드 RPC 호스트 6건 — 전부 Atos-TRC 부록(성공 페치)으로 재확인되어 verified 승격
- 분류 변경: 없음 (기존 분류된 항목이 버킷을 이동한 사례는 없음; 아래 3건은 신규 추가)
- 신규 검토 필요: +3 (advocacy.microsoft.com, 5ppljcs.microsoft.com, grabify.link)
- 신규 보고서: [github.com/Atos-TRC/EtherRAT-appendixes](https://github.com/Atos-TRC/EtherRAT-appendixes) (atos.net 원문 자체는 이번에도 차단, GitHub 미러로 최초 확보)

## 스크립트 반영 필요 (수작업)
- `$IOC_C2Domains`에 신규 도메인 43건 추가 (목록은 `SCRIPT-SYNC.md` 참고)
- `$ETH_RPC_Hosts`에 신규 호스트 6건 추가 (eth-mainnet.public.blastapi.io, eth.drpc.org, eth.merkle.io, ethereum-rpc.publicnode.com, mainnet.gateway.tenderly.co, rpc.mevblocker.io)
- 라인 141 `$exts` 배열에 `'*.dat'`, `'*.tmp'` 추가 검토
- `svchost.log` 하드코딩 로그 파일명에 대한 전용 탐지 체크 추가 검토
- 위장 도구명 39종(해시 미확보)은 향후 샘플 공개 시 해시 수집 대상으로 감시 — 상세는 `SCRIPT-SYNC.md`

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
- [EtherRAT-appendixes](https://github.com/Atos-TRC/EtherRAT-appendixes) — 날짜 불명 (리포지토리 "3 Commits"만 확인, 커밋 날짜 비공개) — fetched (GitHub 미러)
- [EtherRAT Distribution: Spoofing Administrative Tools via GitHub Facades](https://atos.net/en/lp/cybershield/etherrat-distribution-spoofing-administrative-tools-via-github-facades) — 날짜 불명 — blocked (동일 내용은 위 GitHub 미러로 확보)
- [Inside a malicious infrastructure delivering EtherRAT, phishing pages, and malicious software](https://www.malwarebytes.com/blog/threat-intel/2026/06/inside-a-malicious-infrastructure-delivering-etherrat-phishing-pages-and-malicious-software) — 2026-06 — blocked
- [The Gentlemen Affiliate Deploys EtherRAT Across Windows Networks Using Ethereum Smart Contract C2](https://hunt.io/blog/the-gentlemen-etherrat-ethereum-smart-contract-c2) — 날짜 불명 — blocked
- [New EtherRAT Variant Uses Trojanized Tftpd64 Installer to Bridge Web2 Malware and Web3 Theft](https://cybersecuritynews.com/new-etherrat-variant-uses-trojanized-tftpd64-installer/amp/) — 날짜 불명 — blocked
- 기존 시드 10 C2 도메인, 6 RPC 호스트, 11 SHA-256 해시 — `SearchStrike-Checker.ps1` — seed(.ps1)
