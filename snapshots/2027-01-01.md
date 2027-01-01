# SearchStrike IOC Snapshot — 2027-01-01 UTC

## 수집 상태
- 페치 성공: [Microsoft Security Blog 검색](https://www.microsoft.com/en-us/security/blog/?s=SearchStrike) (결과 0건 — "Nothing found"), [cloud.google.com/blog/topics/threat-intelligence](https://cloud.google.com/blog/topics/threat-intelligence) (최신 게시물 11건 표시, SearchStrike/EtherRAT 관련 없음)
- 페치 차단: krcert[.]or[.]kr, boho[.]or[.]kr, asec.ahnlab[.]com, igloo[.]co[.]kr, sk-shieldus[.]com (전부 ENOTFOUND)
- 한국 소스 접근 가능 여부: 전부 불가 (krcert/boho/asec/igloo/sk-shieldus) — 2026-12-20부터 연속 13회 실행 모두 불가
- `github.com/Atos-TRC/EtherRAT-appendixes` 저장소를 익명 git clone으로 재확인: 최신 커밋이 여전히 `5dc711a` (2026-04-16, 신규 커밋 없음). CSV 5종(도메인 68행=62고유호스트, RPC 9행, 위장 GitHub 저장소 43행, 지갑/컨트랙트 27쌍, TTP 전체)을 기존 `iocs/` 데이터(domains.txt 58건 + needs-review.txt 6건 = 64건 + 중복 호스트 "mymexico.socia" 1건[동일 도메인 mymexico.social의 절단된 중복 기록, 별개 호스트 아님])와 항목 단위로 전수 diff했으며 완전히 일치 — 신규 확정 항목 없음
- seed: 11 / 검증: 다수(seed C2 10건 전원 2026-11-30 승격 완료) / 미검증: 3 / 검토 필요: 6

## 캠페인 개요
변동 없음 — 전일(2026-12-31)과 동일. SearchStrike(= EtherRAT, Atos-TRC 명명)는 Node.js 기반 RAT로, 위장된 관리 도구 설치파일(Tftpd64/Postman/WinDbg/PsExec/USMT/IntuneWinAppUtil/BgInfo/RDCMan 등 총 50종 — 해시 확보분은 8종뿐)을 통해 배포되며, `node.exe`를 `%LOCALAPPDATA%` 하위 무작위 6자리 디렉터리에 드롭하고 HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키로 지속성을 확보합니다. C2는 공개 이더리움 RPC 엔드포인트(Flashbots, LlamaRPC, drpc.org, Merkle, PublicNode, BlastAPI, 1rpc.io, Tenderly, MEV Blocker, Payload)를 통해 스마트컨트랙트에서 현재 C2 주소를 읽어오는 "EtherHiding" 기법을 사용합니다.

## 공격자 C2 도메인 (차단 대상) (58)
전체 목록은 `iocs/domains.txt` 참고(IP 5건 포함). 전일 대비 변동 없음. 예시:
- 9jaarenaxtra[.]com, aabstone[.]com, mbml-writer-info[.]info 등 43건 — verified (Atos-TRC 부록 contract-event 표 재확인)
- apparatus-contributions-understood-accommodation[.]trycloudflare[.]com 등 trycloudflare[.]com 하위 8건 — verified
- 91.215.85.42, 91.221.190.12, 135.125.255.55, 173.249.8.102, 193.233.126.94 — verified (IP 기반 C2, 검사 로직 스크립트 미반영)

## 악용된 정상 인프라 — 블록체인 RPC (차단 금지, 헌팅 신호로만 사용) (13)
1rpc.io, eth-mainnet.public.blastapi.io, eth.drpc.org, eth.llamarpc.com, eth.merkle.io, ethereum-rpc.publicnode.com, mainnet.blockpi.network, mainnet.gateway.tenderly.co, rpc.blastapi.io, rpc.drpc.io, rpc.flashbots.net, rpc.mevblocker.io, rpc.payload.de

## 검토 필요 (6)
- 5ppljcs.microsoft[.]com — microsoft.com 하위 도메인 형태이나 실제 소유 확인 불가, 차단 금지
- advocacy.microsoft[.]com — 상동
- grabify[.]link — 공개 IP 로깅 서비스가 악용된 것으로 보이나 3단계 분류 어디에도 맞지 않음
- hereusers.allsettled[.]net — RPC 인프라로 보이지 않고 어떤 RPC 제공업체와도 불일치
- rpc.lokichain[.]io — 알려진 주요 RPC 제공업체 아님
- rpc.mevblock[.]io — 정상 서비스는 `rpc.mevblocker.io`(철자 상이); 오탈자 또는 사칭 도메인 의혹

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

## 호스트 IOC · 행위
- `%LOCALAPPDATA%` 하위 무작위 6자리 디렉터리에 `node.exe` 드롭
- HKCU/HKLM Run 키 및 16진수 이름의 레지스트리 서브키를 통한 지속성
- 프로세스 체인: `msiexec → cmd → node.exe`, `explorer → node.exe`
- AppData/Temp 하위 고엔트로피 설정 페이로드: `.xml`, `.bak`, `.cfg`, `.bin`, `.ini` (Atos-TRC 부록은 `.dat`, `.tmp`도 명시 — 스크립트 미반영)
- 하드코딩된 로그 파일명 `svchost.log` (AppData/Temp 하위 생성) — 스크립트 미반영
- bitsadmin/tar 명령어가 빈 문자열로 분할되어 실행되는 커맨드라인 난독화(T1027.010) — 스크립트 미반영

## 이번 실행 변경사항
- 신규 C2: 없음
- 신규 해시: 없음
- 승격(→검증): 없음
- 분류 변경: 없음
- 신규 보고서: 없음 — microsoft.com(검색 결과 0건)과 cloud.google.com(threat-intelligence 블로그 최신 11건 — GTIG AI Threat Tracker, PLUME CASTLE, ARMORY CASTLE×2, COLD RELIC, LLMJacking, XCPE Botnet, ARTEX, Ephemeral Supply Chain Tampering, AI 취약점 동향, Citrix NetScaler 등 — 전부 SearchStrike/EtherRAT 무관) 페치는 성공했으나 관련 게시물 없음. WebSearch 5건(한국어 쿼리 포함)에서도 "SearchStrike"·"마야" 명칭을 직접 다루는 1차 출처는 여전히 검색되지 않았고, 기존에 이미 특정된 EtherRAT 2차 보도(vpncentral.com, scworld.com, malwarebytes.com, unit42.paloaltonetworks.com Aeternum, atos.net, dev.to, infosecurity-magazine.com, elastic.co, gbhackers.com)만 재확인되었습니다. 신규로 관찰된 관련 없는 캠페인(컨텍스트, IOC 미채택): Woodgnat(node.exe 기반이나 별개 캠페인, C2 IP 94.156.114.250/178.16.55.232는 SearchStrike와 무관), Smargaft(BNB Smart Chain 기반 EtherHiding 변형, 별개 패밀리). 한국 소스 5곳 전부 ENOTFOUND로 2026-12-20부터 13회 연속 접근 불가 유지. `github.com/Atos-TRC/EtherRAT-appendixes`는 2026-04-16 커밋(`5dc711a`)에서 변동 없음 재확인(도메인 62고유호스트, RPC 9건, 위장 저장소 43건, 지갑/컨트랙트 27쌍, TTP 전체 전수 diff 완전 일치). 참고: 저장소 원시 데이터에 `mymexico.socia`(절단된 중복 레코드)가 관찰되었으나 `mymexico.social`과 동일 도메인의 기록 손상일 뿐 별개 호스트가 아니므로 신규 지표로 채택하지 않음.

## 스크립트 반영 필요 (수작업)
`SCRIPT-SYNC.md` 참고 — 핵심 미반영 항목(변동 없음):
1. `$IOC_C2Domains`에 신규 C2 도메인 43건 추가 (2026-11-30 최초 발견)
2. IP 기반 C2 5건(91.215.85.42 등)에 대한 검사 로직 자체가 없음 — `$IOC_C2IPs` 배열 + 네트워크 연결 대조 로직 신규 추가 검토 (2026-12-10 최초 발견)
3. `$ETH_RPC_Hosts`에 7건 추가 (1rpc.io, eth-mainnet.public.blastapi.io, eth.drpc.org, eth.merkle.io, ethereum-rpc.publicnode.com, mainnet.gateway.tenderly.co, rpc.mevblocker.io) (2026-11-30/12-07)
4. 고엔트로피 페이로드 확장자(`$exts`, 라인 141)에 `.dat`, `.tmp` 추가 검토 (2026-11-30)
5. 신규 호스트 아티팩트: `svchost.log` 로그 파일명 체크, node.exe 무확장자 리네임 드롭, bitsadmin/tar 빈 문자열 분할 커맨드라인 탐지(T1027.010) (2026-11-30/12-19)
6. 위장 대상 도구명 감시 목록 39종 — 해시 미확보로 배열 반영 불가 (2026-11-30)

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
- [EtherRAT-appendixes (Atos-TRC GitHub)](https://github.com/Atos-TRC/EtherRAT-appendixes) — 2026-04-16 (커밋 5dc711a) — fetched (git clone, 변동 없음 재확인)
- [Microsoft Security Blog 검색](https://www.microsoft.com/en-us/security/blog/?s=SearchStrike) — 2027-01-01 — fetched (관련 게시물 0건)
- [Google Cloud Threat Intelligence Blog](https://cloud.google.com/blog/topics/threat-intelligence) — 2027-01-01 — fetched (관련 게시물 없음)
- krcert.or.kr — 2027-01-01 — blocked (ENOTFOUND)
- boho.or.kr — 2027-01-01 — blocked (ENOTFOUND)
- asec.ahnlab.com — 2027-01-01 — blocked (ENOTFOUND)
- igloo.co.kr — 2027-01-01 — blocked (ENOTFOUND)
- sk-shieldus.com — 2027-01-01 — blocked (ENOTFOUND)
- `SearchStrike-Checker.ps1` 하드코딩 배열 — 2026-08-31 — seed(.ps1)
