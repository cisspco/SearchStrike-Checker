# SearchStrike IOC Snapshot — 2026-12-20 UTC

## 수집 상태
- 페치 성공: github.com/Atos-TRC/EtherRAT-appendixes (재확인 — 신규 IOC 없음, 전체 전수 diff 일치)
- 페치 차단: www.sysdig.com (ENOTFOUND, 신규 시도 2건 — EtherRAT react2shell 분석 기사), www.malwarebytes.com (ENOTFOUND, 신규 시도), gbhackers.com (ENOTFOUND, 신규 시도), cybersecuritynews.com (ENOTFOUND, 신규 시도), dev.to (ENOTFOUND, 신규 시도), igloo.co.kr (ENOTFOUND, 신규 시도 — 미검증 상태였던 한국 소스 5곳 중 마지막 1곳)
- 한국 소스 접근 가능 여부: krcert.or.kr, boho.or.kr, asec.ahnlab.com, sk-shieldus.com에 이어 이번 실행에서 igloo.co.kr도 ENOTFOUND로 확인 — 작업 지시에 명시된 한국 소스 5곳 전부 이 샌드박스에서 접근 불가함이 확정됨.
- seed: 12 (해시 11 + RPC 1) / 검증: 70 (C2 58 + RPC 12) / 미검증: 0 / 검토 필요: 6

## 캠페인 개요
SearchStrike(= 2차 보도 기준 EtherRAT으로 통칭)는 Tftpd64, Postman, WinDbg, PsExec, USMT, IntuneWinAppUtil, BgInfo, RDCMan을 비롯해 IT 관리자/개발자가 흔히 쓰는 정상 유틸리티를 위장한 트로이목마 설치파일로 시작되며, `%LOCALAPPDATA%` 하위의 무작위 6자리 디렉터리에 node.exe를 드롭하고 HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트를 통해 블록체인 스마트컨트랙트에 숨겨진 주소를 `eth_call`로 조회하는 "EtherHiding" 기법을 사용합니다. 캠페인 개요 자체는 전날(2026-12-19) 대비 동일합니다.

**이번 실행 핵심 변화:** IOC(도메인/IP/RPC/해시/TTP) 신규 없음. `github.com/Atos-TRC/EtherRAT-appendixes`를 재페치해 도메인 53건 + IP 5건, RPC 9건(TTP 표 기준), 지갑→컨트랙트 쌍 26건, 위장 GitHub 저장소 목록, bitsadmin/tar 명령줄 난독화(T1027.010) 등 전체 내용을 기존 `iocs/` 데이터와 전수 대조했으며 완전히 일치해 신규 반영 항목은 없었습니다. 새로 시도한 WebSearch 결과에서 EtherRAT를 다룬 신규 매체(sysdig.com의 "react2shell" 임플란트 분석 2건, malwarebytes.com, gbhackers.com, cybersecuritynews.com, dev.to)를 특정했으나 전부 ENOTFOUND로 페치가 차단되어 본문을 확인하지 못했습니다 — 이 기사들이 제목에서 언급하는 "react2shell 임플란트가 5개 페이로드를 전달" 등의 디테일은 아직 미검증 상태이며, 향후 해당 도메인들이 허용되면 재시도가 필요합니다. 한국어 "SearchStrike 마야 침해사고" 쿼리에서도 이번에 "SearchStrike"·"마야" 명칭을 직접 언급하는 보도는 검색되지 않았습니다 — 모든 2차 보도는 "EtherRAT" 명칭으로만 다뤄집니다. igloo.co.kr을 이번에 처음 시도했으나 ENOTFOUND로 차단되어, 작업 지시에 명시된 한국 소스 5곳(krcert, boho, asec, igloo, sk-shieldus) 전부 이 샌드박스 네트워크 정책상 접근 불가함이 확정되었습니다.

## 공격자 C2 도메인 (차단 대상) (58)
전체 목록은 `iocs/domains.txt` 참고. 이번 실행 신규: 없음.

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
- rpc.flashbots[.]net — Flashbots Protect RPC (이번 재페치에서도 `/fast` 경로 변형으로 재확인)
- rpc.mevblocker[.]io — MEV Blocker
- rpc.payload[.]de — Payload

## 검토 필요 (6)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태로 Atos-TRC 부록 contract-event 표에 등장(이번 재페치에서도 동일하게 재확인)하나 실제 Microsoft 소유 인프라인지 파싱 오류인지 불명확. **절대 차단 금지**(합법적 microsoft.com 트래픽 차단 위험).
- advocacy.microsoft[.]com — 위와 동일한 이유로 검토 필요, **절대 차단 금지**.
- grabify[.]link — 경로 `/SEFKGU`로 피해자 IP 로깅에 악용된 것으로 보이는 공개 IP 로거 서비스(이번 재페치에서도 동일 경로 및 쿼리스트링 변형으로 재확인). 공격자 소유도 RPC 제공업체도 아니라 3단계 분류에 깔끔히 들어가지 않음.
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

이번 실행에서 신규로 확보한 해시는 없음. (Atos-TRC 부록의 위장 GitHub 저장소 목록에도 해시가 제공된 항목은 여전히 없음.)

## 호스트 IOC · 행위
`%LOCALAPPDATA%\<무작위 6자리>\` 하위 node.exe 드롭(확장자 없는 무작위 문자열로 리네임), HKCU/HKLM Run 키/16진수 서브키 지속성, `msiexec → cmd.exe → node.exe` 체인(MSI CustomAction Type 1250, 시퀀스 4001, `start /min cmd /c call`로 숨김 재실행), 고엔트로피 페이로드 확장자(`.xml/.bak/.cfg/.bin/.ini` + 미반영 `.dat/.tmp`), `svchost.log` 하드코딩 로그 파일명, `eth_call`(함수 셀렉터 `0x7d434425`) 기반 EtherHiding C2, 60초 간격 폴링(setInterval), Node.js v18.17.0/v20.10.0 nodejs.org에서 다운로드, Stage 3 OBFuscator.io 난독화, PowerShell 화면 캡처/정찰 활동, bitsadmin/tar 명령어 빈 문자열 분할을 통한 키워드 탐지 우회(T1027.010, 2026-12-19 확인).

## 이번 실행 변경사항
- 신규 C2: 없음
- 신규 해시: 없음
- 승격(→검증): 없음
- 분류 변경: 없음
- 신규 보고서: 없음 (신규 특정한 sysdig.com 2건/malwarebytes.com/gbhackers.com/cybersecuritynews.com/dev.to는 전부 ENOTFOUND로 차단되어 본문 미확인)

## 스크립트 반영 필요 (수작업)
2026-11-30, 2026-12-10, 2026-12-19 확보분이 아직 `SearchStrike-Checker.ps1`에 반영되지 않았습니다 (스크립트는 2026-10-22 시드 커밋 이후 변경 없음). 상세 목록은 `SCRIPT-SYNC.md` 참고:
- IP 기반 C2 5건에 대한 검사 로직 자체가 스크립트에 없음 (`$IOC_C2IPs` 배열 신규 검토 필요)
- `$IOC_C2Domains`에 신규 도메인 43건 추가
- `$ETH_RPC_Hosts`에 신규 호스트 7건 추가
- 라인 141 `$exts` 배열에 `'*.dat'`, `'*.tmp'` 추가 검토
- `svchost.log` 하드코딩 로그 파일명에 대한 전용 탐지 체크 추가 검토
- bitsadmin/tar 명령어가 빈 문자열로 분할되어 실행되는 패턴에 대한 커맨드라인 탐지 로직 추가 검토 (T1027.010)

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
- [Atos-TRC/EtherRAT-appendixes (GitHub)](https://github.com/Atos-TRC/EtherRAT-appendixes) — 2026-12-20 — fetched (전체 재확인, 신규 없음)
- [Sysdig — EtherRAT dissected: react2shell implant delivers 5 payloads](https://www.sysdig.com/blog/etherrat-dissected-how-a-react2shell-implant-delivers-5-payloads-through-blockchain-c2) — blocked (ENOTFOUND, 신규 시도)
- [Sysdig — EtherRAT: DPRK uses novel Ethereum implant in react2shell attacks](https://www.sysdig.com/blog/etherrat-dprk-uses-novel-ethereum-implant-in-react2shell-attacks) — blocked (ENOTFOUND, 신규 시도)
- [Malwarebytes — Inside a malicious infrastructure delivering EtherRAT](https://www.malwarebytes.com/blog/threat-intel/2026/06/inside-a-malicious-infrastructure-delivering-etherrat-phishing-pages-and-malicious-software) — blocked (ENOTFOUND, 신규 시도)
- [GBHackers — Ethereum-based EtherRAT](https://gbhackers.com/ethereum-based-etherrat/) — blocked (ENOTFOUND, 신규 시도)
- [Cyber Security News — Hackers use EtherRAT and EtherHiding](https://cybersecuritynews.com/hackers-use-etherrat-and-etherhiding/) — blocked (ENOTFOUND, 신규 시도)
- [dev.to — EtherRAT: how North Korean hackers weaponized Ethereum smart contracts](https://dev.to/ohmygod/etherrat-how-north-korean-hackers-weaponized-ethereum-smart-contracts-into-an-unkillable-command-4pfl) — blocked (ENOTFOUND, 신규 시도)
- igloo.co.kr — blocked (ENOTFOUND, 신규 시도 — 한국 소스 5곳 중 마지막으로 시도)
- 기존 시드 11 SHA-256 해시, 53 C2 도메인 + IP 5건, RPC 호스트 13건 — 이전 실행 기록 참고
