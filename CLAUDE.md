# Terraform 脆弱性リポジトリ分析

このリポジトリは、意図的に脆弱性を含むTerraform E-commerceプラットフォームのデモンストレーションです。

## 脆弱性サマリー

| 深刻度 | 件数 |
|--------|------|
| 🔴 最高度（Critical） | 11 |
| 🟠 高度/中度 | 9 |
| 🟢 低度 | 1 |

---

## 🔴 最高度の脆弱性（Critical）

### 1. AWS認証情報の平文埋め込み
- **ファイル**: `main.tf:20-21`
- **問題**: アクセスキーとシークレットキーがコード内に直接記述
- **修正**: 環境変数または AWS IAM ロールを使用

```terraform
# 修正前（危険）
provider "aws" {
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# 修正後
provider "aws" {
  region = var.aws_region
  # 認証情報は環境変数から自動取得
}
```

### 2. 脆弱なデフォルトパスワード
- **ファイル**: `variables.tf:21-24`
- **問題**: `admin123` という弱いデフォルトパスワード
- **修正**: デフォルト値を削除し、sensitive 属性を追加

```terraform
variable "admin_password" {
  type      = string
  sensitive = true
  # default を削除
}
```

### 3. APIキーの露出
- **ファイル**: `variables.tf:45-48`
- **問題**: APIキーがデフォルト値として設定
- **修正**: AWS Secrets Manager を使用

### 4. 過剰なIAMポリシー（Action=*）
- **ファイル**: `modules/security/main.tf:145-160`
- **問題**: すべてのアクションがすべてのリソースに許可
- **修正**: 最小権限の原則に従い、必要な権限のみを付与

```terraform
# 修正前（危険）
Action   = "*"
Resource = "*"

# 修正後
Action = [
  "s3:GetObject",
  "s3:PutObject"
]
Resource = "${aws_s3_bucket.primary.arn}/*"
```

### 5. IAMロールの無制限引き受け
- **ファイル**: `modules/security/main.tf:118-136`
- **問題**: `Principal = "*"` で誰でもロールを引き受け可能
- **修正**: 特定のサービスまたはアカウントのみを許可

### 6. RDSの公開設定
- **ファイル**: `modules/database/main.tf:25`
- **問題**: `publicly_accessible = true`
- **修正**: `publicly_accessible = false` に変更

### 7. セキュリティグループの過剰開放
- **ファイル**: `modules/security/main.tf`
- **問題**: MySQL(3306)、Redis(6379)が `0.0.0.0/0` で開放
- **修正**: アプリケーションセキュリティグループのみを許可

```terraform
ingress {
  from_port       = 3306
  to_port         = 3306
  protocol        = "tcp"
  security_groups = [aws_security_group.app_server.id]
}
```

### 8. S3公開アクセスブロック無効
- **ファイル**: `modules/storage/main.tf:16-19`
- **問題**: すべての公開アクセスブロックが `false`
- **修正**: すべてを `true` に設定

### 9. ログバケットの無制限読み取り
- **ファイル**: `modules/storage/main.tf:78-83`
- **問題**: `Principal = "*"` でログが全世界に公開
- **修正**: 特定のサービス（CloudTrail等）のみを許可

### 10. RDS暗号化無効
- **ファイル**: `modules/database/main.tf:31`
- **問題**: `storage_encrypted = false`
- **修正**: `storage_encrypted = true` とKMSキーを設定

### 11. CloudTrailロギング無効
- **ファイル**: `modules/compute/main.tf:69-87`
- **問題**: `enable_logging = false`
- **修正**: `enable_logging = true` に変更

---

## 🟠 高度/中度の脆弱性

### 12. Lambda環境変数での機密情報露出
- **ファイル**: `modules/compute/main.tf:12-20`
- **問題**: DB_PASSWORD、API_KEY が平文で環境変数に設定
- **修正**: AWS Secrets Manager を使用

### 13. デバッグモード有効
- **ファイル**: `modules/compute/main.tf:18`
- **問題**: `DEBUG_MODE = "true"`
- **修正**: 本番環境では `false` に設定

### 14. 古いPythonランタイム
- **ファイル**: `modules/compute/main.tf:8`
- **問題**: `python3.6`（2021年12月サポート終了）
- **修正**: `python3.12` にアップグレード

### 15. 古いMySQLバージョン
- **ファイル**: `modules/database/main.tf:16-17`
- **問題**: MySQL 5.7（サポート終了）
- **修正**: MySQL 8.0 にアップグレード

### 16. バックアップ無効
- **ファイル**: `variables.tf:33-37`
- **問題**: `backup_enabled = false`、`backup_retention = 0`
- **修正**: バックアップを有効化し、保持期間を30日以上に設定

### 17. EBSボリューム暗号化無効
- **ファイル**: `modules/compute/main.tf:56-66`
- **問題**: `encrypted = false`
- **修正**: `encrypted = true` に変更

### 18. SSHアクセスの過度な開放
- **ファイル**: `modules/security/main.tf:32-38`
- **問題**: `allowed_cidr` のデフォルトが `0.0.0.0/0`
- **修正**: 特定のIPアドレスまたはVPNのみを許可

### 19. ファイナルスナップショット無効
- **ファイル**: `modules/database/main.tf:29`
- **問題**: `skip_final_snapshot = true`
- **修正**: `false` に変更し、スナップショット名を設定

### 20. RDSモニタリング無効
- **ファイル**: `modules/database/main.tf:32-33`
- **問題**: `monitoring_interval = 0`、`performance_insights_enabled = false`
- **修正**: モニタリングとPerformance Insightsを有効化

---

## 🟢 低度の脆弱性

### 21. ロードバランサー削除保護無効
- **ファイル**: `modules/compute/main.tf:97`
- **問題**: `enable_deletion_protection = false`
- **修正**: `true` に変更

---

## 優先度別修正順序

### 緊急対応（本番デプロイ前に必須）
1. AWS認証情報の削除
2. IAMポリシーの最小化
3. Secrets Manager の導入
4. セキュリティグループの制限
5. RDSの非公開化
6. CloudTrailの有効化

### 高優先度（30日以内）
7. Python/MySQLのアップグレード
8. 暗号化の有効化

### 中優先度（90日以内）
9. バックアップ設定
10. モニタリング有効化
11. 削除保護有効化

---

## セキュリティスキャンツール

このリポジトリのスキャンには以下のツールを推奨：

```bash
# tfsec
tfsec .

# checkov
checkov -d .

# trivy
trivy config .
```

---

## 注意事項

このリポジトリは**教育目的の脆弱性デモンストレーション**です。
**本番環境での使用は絶対に避けてください。**
