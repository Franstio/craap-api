<?php
declare(strict_types=1);

/** Reads the hardcoded CRAAP questions from data/questions.json. */
final class QuestionRepository
{
    private array $data;

    public function __construct(string $file)
    {
        if (!is_file($file)) {
            throw new RuntimeException('questions.json not found');
        }
        $this->data = json_decode((string) file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
    }

    public function meta(): array       { return $this->data['meta']; }
    public function dimensions(): array { return $this->data['dimensions']; }

    public function all(?string $dimension = null): array
    {
        $list = $this->data['questions'];
        if ($dimension !== null) {
            $list = array_values(array_filter($list, fn($q) => $q['dimension'] === $dimension));
        }
        return $list;
    }

    public function find(int $id): ?array
    {
        foreach ($this->data['questions'] as $q) {
            if ($q['id'] === $id) return $q;
        }
        return null;
    }

    public function hasDimension(string $key): bool
    {
        foreach ($this->data['dimensions'] as $d) {
            if ($d['key'] === $key) return true;
        }
        return false;
    }
}
