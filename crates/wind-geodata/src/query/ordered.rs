//! First matching rule across a run of selectors. The priority is the
//! original rule position, independent of the specificity of a match.
use crate::{blocks::BlockId, cache};

// Each snapshot owns its validated tables. Keep the concrete types here
// so the file cache never needs to erase types or downcast on a hit.
#[derive(Default)]
pub(crate) struct Tables {
	sites: cache::Verified<SiteTable>,
	ips: cache::Verified<IpTable>,
	ports: cache::Verified<PortTable>,
}

macro_rules! mapped_table {
	($table:ident, $view:ident, $index:ty, $parse:path, $field:ident) => {
		type $view<'a> = $index;
		self_cell::self_cell! {
			pub(super) struct $table {
				owner: cache::Archive,
				#[covariant]
				dependent: $view,
			}
		}

		impl $table {
			fn load(
				db: Option<&crate::GeoData>,
				rules: impl Iterator<Item = <Self as cache::IndexIdentity>::Entry>,
				build: impl FnOnce() -> Result<Vec<u8>, crate::GeoDataError>,
				validate: impl Fn(&$view<'_>) -> Result<(), crate::GeoDataError>,
			) -> Result<std::sync::Arc<Self>, crate::GeoDataError> {
				let cache = db.and_then(|db| Some((db.indexes.as_ref()?.key::<Self>(rules), &db.tables.$field)));
				cache::acl_index(cache, build, |archive| {
					Self::try_new(archive, |owner| {
						let index = $parse(owner.payload())?;
						validate(&index)?;
						Ok(index)
					})
				})
			}
		}
	};
}

mod site;
mod spans;

pub use site::GeoSiteMap;
use site::SiteTable;
pub use spans::{GeoIpMap, PortMap};
use spans::{IpTable, PortTable};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank(usize);

#[derive(Clone, Copy)]
struct RankedRow<R> {
	rank: Rank,
	block: BlockId,
	row: R,
}
