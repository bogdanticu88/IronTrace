def text: tostring | gsub("[\u0000-\u001f]";" ");
def walk_products($vendor;$model;$release;$range):
  (if .category=="vendor" then .name else $vendor end) as $v
  | (if .category=="product_name" then .name else $model end) as $m
  | (if .category=="product_version" then .name else $release end) as $r
  | (if .category=="product_version_range" then .name else $range end) as $scope
  | (if .product then {key:.product.product_id,value:[$v,($m // .product.name),$r,.product.name,$scope]} else empty end),
    (.branches[]? | walk_products($v;$m;$r;$scope));
.document as $doc
| if $doc.tracking.status=="draft" then error("draft advisory") else . end
| [.product_tree.branches[]? | walk_products(null;null;null;null)] as $entries
| if ($entries|length)!=($entries|unique_by(.key)|length) then error("duplicate product ID") else . end
| ($entries | from_entries) as $products
| .vulnerabilities[] as $issue
| ($issue.cve // $issue.title // $doc.tracking.id) as $subject
| ($issue.product_status // {} | to_entries) as $statuses
| if ([$statuses[].value[]]|length)==0 then error("no status") else . end
| $statuses[] as $status
| $status.value[] as $pid
| ($products[$pid] // error("unresolved CSAF product: " + $pid)) as $p
| (if $p[2]==null or $p[4]!=null then "review"
   elif $status.key=="known_affected" then "affected"
   elif $status.key=="known_not_affected" or $status.key=="fixed" then "unaffected"
   else "review" end) as $claim
| [([$doc.tracking.id,$subject,$pid,$status.key]|@json),$subject,$doc.title,
   ($p[0] // $doc.publisher.name),$p[1],(if $p[4]!=null then "" else ($p[2] // "") end),$doc.tracking.id,
   $doc.publisher.name,$doc.tracking.current_release_date[0:10],$claim,
   ($p[3]+" / "+$status.key),$p[3],($p[4] // ""),$status.key]
| map(if .==null then error("missing CSAF field") else text end) | @csv
