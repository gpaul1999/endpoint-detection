# CONTRIBUTING.md — Development Standards

> Đọc file này trước khi bắt đầu code. Áp dụng nhất quán = ít bug + dễ review.

---

## 1. Git Workflow

### Branch naming
```
feat/FEE-123-add-fee-type-search
fix/FEE-456-handle-null-charge-method
chore/update-dependencies
refactor/extract-payment-service
docs/update-api-reference
```

### Commit message (Conventional Commits)
```
<type>(<scope>): <description>

feat(fee-types): add keyset pagination
fix(auth): handle expired refresh token edge case
chore(deps): upgrade TypeORM to 0.3.20
refactor(query): replace optional filter with dynamic query builder
test(fee-types): add missing filter combination tests
docs(api): document fee-types pagination cursor

BREAKING CHANGE: (nếu có)
```

### Pull Request checklist
```
- [ ] Tên branch đúng convention
- [ ] Commit messages rõ ràng
- [ ] Code tự review lại trước khi tạo PR
- [ ] Unit tests pass
- [ ] Không có console.log / debug code
- [ ] Env vars mới đã thêm vào .env.example
- [ ] DEVLOG.md đã cập nhật
- [ ] ADR tạo nếu có quyết định kỹ thuật mới
```

---

## 2. Code Standards

### TypeScript
```typescript
// ✅ Explicit types
function getFeeType(id: string): Promise<FeeType | null> {}

// ❌ any
function getFeeType(id: any): Promise<any> {}

// ✅ Readonly cho props không đổi
interface CreateFeeTypeDto {
  readonly code: string;
  readonly name: string;
}

// ✅ Enum cho giá trị cố định
enum FeeTypeStatus {
  ACTIVE = 'active',
  INACTIVE = 'inactive',
}

// ❌ Magic strings
if (status === 'active') {}

// ✅ Constant
if (status === FeeTypeStatus.ACTIVE) {}
```

### Async/Await
```typescript
// ✅ Luôn handle error
try {
  const result = await feeTypeService.create(dto);
  return result;
} catch (error) {
  this.logger.error('Failed to create fee type', { error, dto });
  throw error;
}

// ❌ Fire and forget không có error handling
feeTypeService.create(dto); // Không await, không catch
```

### Naming
```typescript
// ✅ Rõ ràng, đủ context
const normalizedFeeTypeName = normalizeName(dto.name);
const isFeatureEnabled = await featureFlag.isEnabled('new-payment-flow');

// ❌ Quá ngắn, không rõ nghĩa
const n = normalizeName(dto.name);
const flag = await ff.check('new-payment-flow');
```

---

## 3. Database Patterns

### Query builder (TypeORM)
```typescript
// ✅ Dynamic conditions — không dùng optional filter pattern
async findMany(filters: FeeTypeFilters) {
  const qb = this.repo
    .createQueryBuilder('ft')
    .where('ft.deleted_at IS NULL')
    .orderBy('ft.created_at', 'DESC');

  if (filters.status) {
    qb.andWhere('ft.status = :status', { status: filters.status });
  }
  if (filters.chargeMethod) {
    qb.andWhere('ft.charge_method = :chargeMethod', { chargeMethod: filters.chargeMethod });
  }
  if (filters.nameSearch) {
    qb.andWhere('ft.name_normalized LIKE :name', {
      name: `${filters.nameSearch}%`, // Luôn suffix wildcard, không prefix
    });
  }

  // Keyset pagination
  if (filters.cursor) {
    qb.andWhere('ft.created_at < :cursor', { cursor: filters.cursor });
  }
  qb.limit(filters.limit + 1); // +1 để biết có next page không

  return qb.getMany();
}

// ❌ Optional filter pattern — gây full scan
const results = await this.repo.find({
  where: {
    status: filters.status ?? undefined,
  },
});
```

### Migrations
```typescript
// ✅ Mỗi migration làm 1 việc, có revert
export class AddFeeTypeNormalizedColumn1234567890 implements MigrationInterface {
  async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.addColumn('fee_types', new TableColumn({
      name: 'name_normalized',
      type: 'varchar',
      length: '255',
      isNullable: true,
    }));
    // Backfill existing data
    await queryRunner.query(`
      UPDATE fee_types SET name_normalized = LOWER(UNACCENT(name))
    `);
    await queryRunner.changeColumn('fee_types', 'name_normalized', new TableColumn({
      name: 'name_normalized',
      type: 'varchar',
      length: '255',
      isNullable: false,
    }));
  }

  async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.dropColumn('fee_types', 'name_normalized');
  }
}
```

---

## 4. API Design

### Endpoints
```
GET    /api/v1/fee-types          # List với filters + pagination
POST   /api/v1/fee-types          # Create
GET    /api/v1/fee-types/:id      # Get one
PATCH  /api/v1/fee-types/:id      # Partial update
DELETE /api/v1/fee-types/:id      # Soft delete
```

### Response format
```typescript
// Success list
{
  "data": [...],
  "meta": {
    "limit": 20,
    "total": 150,        // Nếu count được
    "next_cursor": "2026-01-15T10:30:00Z",  // Keyset cursor
    "has_next": true
  }
}

// Success single
{
  "data": { "id": "...", "name": "..." }
}

// Error
{
  "error": {
    "code": "FEE_TYPE_NOT_FOUND",       // Machine-readable
    "message": "Fee type does not exist",  // Human-readable
    "details": { "id": "..." }           // Optional context
  }
}
```

---

## 5. Testing Strategy

```
Unit tests:        Service layer, utils, validators
Integration tests: Repository layer với test DB
E2E tests:         Chỉ critical paths (login, checkout flow)
```

```typescript
// ✅ Test behavior, không test implementation
describe('FeeTypeService.findMany', () => {
  it('should filter by status when provided', async () => {
    const result = await service.findMany({ status: 'active' });
    expect(result.every(ft => ft.status === 'active')).toBe(true);
  });

  it('should return all when no filters', async () => {
    const result = await service.findMany({});
    expect(result.length).toBeGreaterThan(0);
  });
});

// ❌ Test implementation details
it('should call repository with exact SQL', async () => {
  expect(mockRepo.query).toHaveBeenCalledWith('SELECT * FROM fee_types WHERE ...');
});
```

---

## 6. Environment Variables

```bash
# .env.example — commit file này, KHÔNG commit .env
# Mọi env var mới phải thêm vào đây với comment mô tả

# Database
DATABASE_URL=postgresql://user:password@localhost:5432/myapp_dev

# Auth
JWT_SECRET=your-secret-here          # Minimum 32 chars
JWT_EXPIRES_IN=15m
JWT_REFRESH_SECRET=your-refresh-secret
JWT_REFRESH_EXPIRES_IN=7d

# App
NODE_ENV=development
PORT=3000
API_PREFIX=api/v1
```

---

## 7. Logging

```typescript
// ✅ Structured logging với context
this.logger.log('Fee type created', {
  feeTypeId: result.id,
  createdBy: userId,
  duration: Date.now() - startTime,
});

this.logger.error('Failed to process payment', {
  orderId,
  amount,
  error: error.message,
  stack: error.stack,
});

// ❌ console.log / string concatenation
console.log('Fee type created: ' + result.id);
```

---

## 8. Khi làm việc với Claude

### Bắt đầu session
```
Đọc CLAUDE.md và DEVLOG.md, sau đó tiếp tục task:
[Mô tả cụ thể]
```

### Kết thúc session
```
Cập nhật DEVLOG.md với những gì chúng ta đã làm hôm nay,
và cập nhật CLAUDE.md nếu có thay đổi về architecture hoặc module status.
```

### Khi gặp quyết định kỹ thuật
```
Tạo ADR cho quyết định này theo template trong docs/decisions/ADR-TEMPLATE.md
```
