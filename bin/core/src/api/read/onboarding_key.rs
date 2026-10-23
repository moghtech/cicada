use cicada_client::api::read::{
  GetOnboardingKey, ListOnboardingKeys,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::Access,
};

impl Resolve<ReadArgs> for ListOnboardingKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The keys within the groups any onboarding key capability of
    // the caller's reaches.
    let access = Access::of(client).await?;
    access.require_area("onboarding_key")?;
    query::onboarding_key::list_all_onboarding_keys(
      &self.terms,
      &self.groups,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      access.area_groups("onboarding_key"),
    )
    .await
  }
}

//

impl Resolve<ReadArgs> for GetOnboardingKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require_area("onboarding_key")?;
    let key =
      query::onboarding_key::get_onboarding_key(&self.id.0).await?;
    access.ensure_sees("onboarding_key", &key.groups)?;
    Ok(key)
  }
}
