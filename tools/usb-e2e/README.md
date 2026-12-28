# USB CCID E2E 手順（手動・CI 対象外）

実カードなしで OpenKeychain の USB CCID 経路を確認するための手動手順です。
CI では実行しません。通常の自動テストは `VirtualOpenPgpCard` を使った JVM テストで行います。

## 構成

1. QEMU に `usb-ccid` コントローラを追加し、`ccid-card-passthrough` でゲストの CCID 通信をホスト側のソフトウェアカードへ転送します。
2. ホスト側のソフトウェアカードは、テスト用 `VirtualOpenPgpCard` と同じ APDU 応答（SELECT / GET DATA / VERIFY / PSO / INTERNAL AUTHENTICATE）を返す小さな TCP サーバーとして動かします。
3. Android-x86 を KVM で起動し、OpenKeychain をインストールして USB トークンとして認識させます。

## QEMU 起動例

```bash
qemu-system-x86_64 \
  -enable-kvm -m 4096 -smp 4 \
  -drive file=android-x86.img,format=raw,if=virtio \
  -device qemu-xhci,id=xhci \
  -chardev socket,id=ccidcard,host=127.0.0.1,port=35963,server=off \
  -device usb-ccid,id=ccid0 \
  -device ccid-card-passthrough,chardev=ccidcard,cardid=1 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
  -display sdl
```

`ccid-card-passthrough` はホスト側ソフトウェアカードへ接続するため、先に `127.0.0.1:35963` で待ち受けサーバーを起動するか、QEMU 側の接続方向に合わせて `server=on` に切り替えてください。QEMU のバージョンにより `usb-ccid` / `ccid-card-passthrough` のプロパティ名が異なるため、`qemu-system-x86_64 -device usb-ccid,help` で確認してください。

## ソフトウェアカード側

`VirtualOpenPgpCard` のトランスポートを APDU バイト列の送受信に置き換えるだけで、同じ応答を再利用できます。

- APDU は `CommandApdu.fromBytes(...)` で解析し、`transceive(...)` の結果を `ResponseApdu.toBytes()` で返します。
- 選択 AID は `D27600012401` で始まる値、GET DATA `6E` は `VirtualOpenPgpCard.buildApplicationRelatedData()` と同じ TLV を返します。
- 署名・復号・認証に使う鍵はテスト用の PGP 秘密鍵を渡し、カード A/B で異なる serial と auth subkey を割り当てます。
- ソフトウェアカードのログには PIN、署名対象の秘密情報、秘密鍵を出力しないでください。

## Android 側での確認

1. Android-x86 イメージを起動し、`adb install` で debug APK を入れる。
2. USB 接続許可ダイアログで仮想 CCID デバイスを許可する。
3. OpenKeychain のセキュリティトークン設定から仮想カードを読み取り、AID / fingerprint / PW ステータスが表示されることを確認する。
4. 2 枚の仮想カードを順にプロモートし、auth サブキーが `DIVERT_TO_CARD` として保持されること、どちらのカードでも認証できることを確認する。
5. 失敗系として、別マスター鍵のカード、`required=master` に対する別サブキー、秘密リングに存在しない明示 auth サブキーを順に試し、エラーになりクラッシュしないことを確認する。
