-- Money attributable to this exact task, separate per phase and currency.
SELECT phase AS "phase!", currency AS "currency!", sum(amount)::text AS "amount!",
       count(*) AS "records!"
FROM usage.record
WHERE task_id = $1 AND source = $2 AND tenant = $3 AND principal = $4
  AND amount IS NOT NULL
GROUP BY phase, currency
ORDER BY phase, currency
LIMIT 101
